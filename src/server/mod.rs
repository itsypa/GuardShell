//! 本地 Web 控制台：axum JSON API + 单页前端。
//!
//! 与原 Go 版本保持相同的安全模型：
//! - 只监听回环地址（除非显式允许远程）；
//! - HttpOnly + SameSite=Strict 的会话 Cookie；
//! - 所有写操作要求 CSRF 令牌（`X-CSRF-Token`）；
//! - 严格的 CSP 与 Host 校验。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::multipart::MultipartRejection;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Extension, FromRequest, Multipart, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::Engine;
use futures_util::{stream, SinkExt, StreamExt};
use include_dir::{include_dir, Dir};
use percent_encoding::{percent_encode, NON_ALPHANUMERIC};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tokio_util::io::ReaderStream;

use crate::error::AppError;
use crate::filemgr::{self, SftpClient};
use crate::security;
use crate::ssh::{
    ConnectConfig, ConnectError, Connection, ExecError, Manager, ManagerOptions, StreamEvent,
};
use crate::store::{
    self, AppSettings, AuditEntry, AuditLog, ProfileDescriptor, ProfileStore, SecretEntry,
    SecretStore, SettingsStore,
};

static WEBUI: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/webui");

const COOKIE_NAME: &str = "guardshell_sid";
const BODY_LIMIT: usize = 110 << 20;

#[derive(Clone, Debug)]
pub struct ServerOptions {
    pub addr: String,
    pub known_hosts_path: PathBuf,
    pub operation_timeout: Duration,
    pub idle_timeout: Duration,
    pub allow_remote: bool,
    pub profiles_path: Option<PathBuf>,
    pub audit_path: Option<PathBuf>,
    pub ui_dir: Option<PathBuf>,
    pub version: String,
}

impl ServerOptions {
    pub fn new(addr: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            known_hosts_path: crate::ssh::known_hosts::default_path(),
            operation_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(12 * 3600),
            allow_remote: false,
            profiles_path: None,
            audit_path: None,
            ui_dir: None,
            version: version.into(),
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub opts: Arc<ServerOptions>,
    pub manager: Arc<Manager>,
    pub sessions: Arc<SessionStore>,
    pub profiles: Arc<ProfileStore>,
    pub secrets: Arc<SecretStore>,
    pub settings: Arc<SettingsStore>,
    pub audit: Arc<AuditLog>,
    /// 正在运行的交互式终端命令输入通道，键为 `会话ID:终端令牌`。
    pub term_inputs: Arc<StdMutex<HashMap<String, tokio::sync::mpsc::Sender<Vec<u8>>>>>,
}

impl AppState {
    pub fn new(opts: ServerOptions) -> Result<Self, AppError> {
        let manager = Arc::new(Manager::new(ManagerOptions {
            known_hosts_path: opts.known_hosts_path.clone(),
            operation_timeout: opts.operation_timeout,
            idle_timeout: opts.idle_timeout,
        }));
        let profiles = Arc::new(ProfileStore::new(opts.profiles_path.clone())?);
        let secrets = Arc::new(SecretStore::for_profiles(opts.profiles_path.as_deref())?);
        // 设置与连接配置放在同一目录，便于便携部署与测试隔离。
        let settings_path = opts
            .profiles_path
            .as_ref()
            .map(|p| p.with_file_name("settings.json"));
        let settings = Arc::new(SettingsStore::new(settings_path)?);
        let audit = Arc::new(AuditLog::new(opts.audit_path.clone())?);
        Ok(Self {
            sessions: Arc::new(SessionStore::new(opts.idle_timeout)),
            opts: Arc::new(opts),
            manager,
            profiles,
            secrets,
            settings,
            audit,
            term_inputs: Arc::new(StdMutex::new(HashMap::new())),
        })
    }
}

// ---------------------------------------------------------------- 会话

pub struct Session {
    pub id: String,
    pub csrf: String,
    conn_id: StdMutex<Option<String>>,
    pending: StdMutex<Option<ConnectConfig>>,
    last_seen: StdMutex<Instant>,
}

impl Session {
    fn new(id: String, csrf: String) -> Self {
        Self {
            id,
            csrf,
            conn_id: StdMutex::new(None),
            pending: StdMutex::new(None),
            last_seen: StdMutex::new(Instant::now()),
        }
    }

    pub fn conn_id(&self) -> Option<String> {
        self.conn_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_conn_id(&self, id: Option<String>) {
        *self.conn_id.lock().unwrap_or_else(|e| e.into_inner()) = id;
    }

    fn pending(&self) -> Option<ConnectConfig> {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn set_pending(&self, cfg: Option<ConnectConfig>) {
        *self.pending.lock().unwrap_or_else(|e| e.into_inner()) = cfg;
    }

    fn touch(&self) {
        *self.last_seen.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    fn idle_for(&self) -> Duration {
        self.last_seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
    }
}

pub struct SessionStore {
    ttl: Duration,
    map: StdMutex<HashMap<String, Arc<Session>>>,
}

impl SessionStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl: if ttl.is_zero() {
                Duration::from_secs(12 * 3600)
            } else {
                ttl
            },
            map: StdMutex::new(HashMap::new()),
        }
    }

    fn get_or_create(&self, id: Option<&str>) -> (Arc<Session>, bool) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(id) = id {
            if let Some(sess) = map.get(id).cloned() {
                if sess.idle_for() <= self.ttl {
                    sess.touch();
                    return (sess, false);
                }
                map.remove(id);
            }
        }
        let sess = Arc::new(Session::new(new_token(), new_token()));
        map.insert(sess.id.clone(), sess.clone());
        let ttl = self.ttl;
        map.retain(|_, old| old.idle_for() <= ttl);
        (sess, true)
    }

    pub fn count(&self) -> usize {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

fn new_token() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

fn cookie_value(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE_NAME)
        .map(|(_, value)| value.to_string())
}

fn cookie_header(token: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict"
    ))
    .expect("cookie 值合法")
}

async fn session_middleware(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let existing = cookie_value(req.headers());
    let (sess, created) = state.sessions.get_or_create(existing.as_deref());
    req.extensions_mut().insert(sess.clone());
    let mut res = next.run(req).await;
    if created {
        res.headers_mut()
            .append(header::SET_COOKIE, cookie_header(&sess.id));
    }
    res
}

fn csrf_ok(sess: &Session, headers: &HeaderMap) -> bool {
    let token = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    token.as_bytes().ct_eq(sess.csrf.as_bytes()).into()
}

// ---------------------------------------------------------------- 错误

pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    pub code: Option<&'static str>,
}

impl ApiError {
    pub fn bad(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
            code: None,
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
            code: None,
        }
    }

    pub fn not_connected() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: "SSH 连接已断开，请重新连接".into(),
            code: Some("not_connected"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "ok": false,
            "error": self.message,
            "code": self.code,
        });
        (self.status, Json(body)).into_response()
    }
}

impl From<AppError> for ApiError {
    fn from(err: AppError) -> Self {
        Self {
            status: StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST),
            message: err.message,
            code: None,
        }
    }
}

impl From<security::SecurityError> for ApiError {
    fn from(err: security::SecurityError) -> Self {
        ApiError::bad(err.to_string())
    }
}

type ApiResult<T = Json<Value>> = Result<T, ApiError>;

/// 把 JSON 解析错误转换成中文 API 错误。
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request<Body>, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(ApiJson(value)),
            Err(rejection) => Err(ApiError::bad(format!(
                "请求内容格式错误: {}",
                rejection.body_text()
            ))),
        }
    }
}

fn require_csrf(sess: &Session, headers: &HeaderMap) -> Result<(), ApiError> {
    if csrf_ok(sess, headers) {
        Ok(())
    } else {
        Err(ApiError::bad("CSRF 校验失败，请刷新页面后重试"))
    }
}

async fn connection_for(state: &AppState, sess: &Session) -> Result<Arc<Connection>, ApiError> {
    let Some(id) = sess.conn_id() else {
        return Err(ApiError {
            status: StatusCode::CONFLICT,
            message: "尚未连接服务器".into(),
            code: Some("not_connected"),
        });
    };
    match state.manager.get(&id).await {
        Some(conn) => {
            conn.touch();
            Ok(conn)
        }
        None => {
            sess.set_conn_id(None);
            Err(ApiError::not_connected())
        }
    }
}

// ---------------------------------------------------------------- 响应辅助

fn result_json(result: &security::OpResult) -> Value {
    json!({
        "message": result.message,
        "steps": result.steps,
        "warnings": result.warnings,
        "backup": result.backup,
    })
}

fn notice(kind: &str, title: &str, message: &str) -> Value {
    json!({"kind": kind, "title": title, "message": message})
}

fn notice_from_result(kind: &str, title: &str, result: &security::OpResult) -> Value {
    json!({
        "kind": kind,
        "title": title,
        "message": result.message,
        "steps": result.steps,
        "warnings": result.warnings,
    })
}

fn record(
    state: &AppState,
    sess: &Session,
    conn: Option<&Connection>,
    action: &str,
    target: &str,
    outcome: &str,
) {
    let _ = sess;
    state.audit.add(AuditEntry {
        time: String::new(),
        action: action.to_string(),
        target: target.to_string(),
        user: conn.map(|c| c.config.user.clone()).unwrap_or_default(),
        outcome: outcome.to_string(),
    });
}

// ---------------------------------------------------------------- 启动

pub struct Server {
    pub state: AppState,
    pub listener: tokio::net::TcpListener,
}

impl Server {
    pub async fn bind(opts: ServerOptions) -> Result<Self, AppError> {
        let addr: SocketAddr = opts
            .addr
            .parse()
            .map_err(|_| AppError::new(format!("监听地址无效: {}", opts.addr)))?;
        if !opts.allow_remote && !addr.ip().is_loopback() {
            return Err(AppError::new(
                "非回环地址必须显式使用 --allow-remote 才允许监听",
            ));
        }
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| AppError::internal(format!("监听 {} 失败: {e}", opts.addr)))?;
        let state = AppState::new(opts)?;
        state.spawn_auto_connect();
        Ok(Self { state, listener })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, AppError> {
        self.listener
            .local_addr()
            .map_err(|e| AppError::internal(format!("读取监听地址失败: {e}")))
    }

    pub fn url(&self) -> String {
        match self.local_addr() {
            Ok(addr) => format!("http://{addr}/"),
            Err(_) => "http://127.0.0.1/".into(),
        }
    }

    pub async fn serve(self) -> Result<(), AppError> {
        let router = self.router();
        axum::serve(self.listener, router)
            .await
            .map_err(|e| AppError::internal(format!("Web 服务退出: {e}")))
    }

    pub fn router(&self) -> Router {
        let state = self.state.clone();
        Router::new()
            .route("/", get(index))
            .route("/favicon.ico", get(favicon))
            .route("/static/{*path}", get(static_file))
            .route("/api/bootstrap", get(bootstrap))
            .route("/api/connect", post(connect))
            .route("/api/connect/trust", post(connect_trust))
            .route("/api/disconnect", post(disconnect))
            .route("/api/servers", get(servers_page))
            .route("/api/profiles/save", post(profile_save))
            .route("/api/profiles/delete", post(profile_delete))
            .route("/api/dashboard", get(dashboard))
            .route("/api/metrics", get(metrics_page))
            .route("/api/users", get(users_page))
            .route("/api/users/add", post(user_add))
            .route("/api/users/password", post(user_password))
            .route("/api/users/login", post(user_login))
            .route("/api/users/update", post(user_update))
            .route("/api/users/delete", post(user_delete))
            .route("/api/users/group", post(user_group))
            .route("/api/ssh", get(ssh_page))
            .route("/api/ssh/logins", get(ssh_logins))
            .route("/api/ssh/port", post(ssh_port))
            .route("/api/ssh/auth", post(ssh_auth))
            .route("/api/ssh/restart", post(ssh_restart))
            .route("/api/ssh/restore", post(ssh_restore))
            .route("/api/fail2ban", get(fail2ban_page))
            .route("/api/fail2ban/ban", post(fail2ban_ban))
            .route("/api/fail2ban/unban", post(fail2ban_unban))
            .route("/api/fail2ban/unban-all", post(fail2ban_unban_all))
            .route("/api/fail2ban/param", post(fail2ban_param))
            .route("/api/fail2ban/whitelist", post(fail2ban_whitelist))
            .route("/api/fail2ban/install", post(fail2ban_install))
            .route("/api/fail2ban/docker-fix", post(fail2ban_docker_fix))
            .route("/api/firewall", get(firewall_page))
            .route("/api/firewall/block", post(firewall_block))
            .route("/api/firewall/unblock", post(firewall_unblock))
            .route("/api/firewall/allow", post(firewall_allow))
            .route("/api/firewall/disallow", post(firewall_disallow))
            .route("/api/firewall/port", post(firewall_port))
            .route("/api/firewall/persist", post(firewall_persist))
            .route("/api/terminal/run", post(terminal_run))
            .route("/api/terminal/stream", post(terminal_stream))
            .route("/api/terminal/input", post(terminal_input))
            .route("/api/terminal/ws", get(terminal_ws))
            .route("/api/sftp/list", get(sftp_list))
            .route("/api/sftp/view", get(sftp_view))
            .route("/api/sftp/download", get(sftp_download))
            .route("/api/sftp/test", post(sftp_test))
            .route("/api/sftp/upload", post(sftp_upload))
            .route("/api/sftp/rename", post(sftp_rename))
            .route("/api/sftp/delete", post(sftp_delete))
            .route("/api/sftp/mkdir", post(sftp_mkdir))
            .route("/api/sftp/save", post(sftp_save))
            .route("/api/audit", get(audit_page))
            .route("/api/settings", get(settings_page).post(settings_save))
            .route("/api/settings/reset", post(settings_reset))
            .layer(DefaultBodyLimit::max(BODY_LIMIT))
            .layer(middleware::from_fn(security_headers))
            .layer(middleware::from_fn_with_state(state.clone(), host_check))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                session_middleware,
            ))
            .with_state(state)
    }
}

async fn security_headers(req: Request<Body>, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self' ws:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

async fn host_check(State(state): State<AppState>, req: Request<Body>, next: Next) -> Response {
    if !state.opts.allow_remote {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !is_loopback_host(host) {
            return (StatusCode::FORBIDDEN, "非法 Host 头").into_response();
        }
    }
    next.run(req).await
}

fn is_loopback_host(hostport: &str) -> bool {
    let host = if hostport.starts_with('[') {
        hostport
            .split_once(']')
            .map(|(h, _)| h.trim_start_matches('['))
            .unwrap_or(hostport)
    } else {
        hostport.split(':').next().unwrap_or(hostport)
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

// ---------------------------------------------------------------- 静态资源

fn read_ui_file(state: &AppState, relative: &str) -> Option<Vec<u8>> {
    if let Some(dir) = &state.opts.ui_dir {
        if let Ok(data) = std::fs::read(dir.join(relative)) {
            return Some(data);
        }
    }
    WEBUI
        .get_file(relative)
        .map(|file| file.contents().to_vec())
}

async fn index(State(state): State<AppState>) -> Response {
    match read_ui_file(&state, "index.html") {
        Some(bytes) => {
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], bytes).into_response()
        }
        None => (StatusCode::NOT_FOUND, "前端资源缺失").into_response(),
    }
}

async fn favicon() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn static_file(
    State(state): State<AppState>,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> Response {
    if path.split('/').any(|seg| seg == ".." || seg.contains('\\')) {
        return (StatusCode::NOT_FOUND, "资源不存在").into_response();
    }
    let relative = format!("static/{path}");
    match read_ui_file(&state, &relative) {
        Some(bytes) => {
            let mime = mime_for(&path);
            (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                bytes,
            )
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "资源不存在").into_response(),
    }
}

fn mime_for(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" => "application/json",
        "woff2" => "font/woff2",
        "html" => "text/html; charset=utf-8",
        _ => "application/octet-stream",
    }
}

// ---------------------------------------------------------------- 服务器与凭据

fn profile_auth(profile: &ProfileDescriptor) -> &'static str {
    if profile.auth_method == "key"
        || (profile.auth_method.trim().is_empty() && profile.key_path.is_some())
    {
        "key"
    } else {
        "password"
    }
}

/// 用保存的凭据构造连接参数；没有可用凭据时返回 None。
fn connect_config_for(
    profile: &ProfileDescriptor,
    secret: Option<&SecretEntry>,
) -> Option<ConnectConfig> {
    let secret = secret.cloned().unwrap_or_default();
    let key_auth = profile_auth(profile) == "key";
    let key_text = if key_auth {
        secret
            .key_text
            .clone()
            .or_else(|| profile.key_path.clone())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let password = if key_auth {
        String::new()
    } else {
        secret.password.clone().unwrap_or_default()
    };
    if password.is_empty() && key_text.trim().is_empty() {
        return None;
    }
    Some(ConnectConfig {
        name: profile.name.clone(),
        host: profile.host.clone(),
        port: if profile.port == 0 { 22 } else { profile.port },
        user: profile.user.clone(),
        key_path: if key_auth {
            profile.key_path.clone().unwrap_or_default()
        } else {
            String::new()
        },
        key_text,
        password,
        passphrase: secret.key_passphrase.unwrap_or_default(),
        trust_new_host_key: false,
    })
}

fn profile_json(state: &AppState, profile: &ProfileDescriptor) -> Value {
    let secret = state.secrets.get(&profile.name);
    json!({
        "name": profile.name,
        "host": profile.host,
        "port": if profile.port == 0 { 22 } else { profile.port },
        "user": profile.user,
        "keyPath": profile.key_path,
        "authMethod": profile_auth(profile),
        "group": profile.group,
        "remark": profile.remark,
        "hasSecret": secret.as_ref().is_some_and(SecretEntry::has_any),
        "hasKey": secret.as_ref().and_then(|s| s.key_text.as_ref()).is_some_and(|v| !v.is_empty()),
    })
}

fn profiles_payload(state: &AppState) -> Value {
    Value::Array(
        state
            .profiles
            .list()
            .iter()
            .map(|p| profile_json(state, p))
            .collect(),
    )
}

impl AppState {
    /// 启动后后台连接所有已保存凭据的服务器；失败只记录日志，不阻塞界面。
    pub fn spawn_auto_connect(&self) {
        let state = self.clone();
        tokio::spawn(async move {
            for profile in state.profiles.list() {
                let Some(secret) = state.secrets.get(&profile.name) else {
                    continue;
                };
                let Some(cfg) = connect_config_for(&profile, Some(&secret)) else {
                    continue;
                };
                match state.manager.connect(&cfg).await {
                    Ok(conn) => {
                        tracing::info!(server = %cfg.label(), target = %conn.target, "自动连接成功")
                    }
                    Err(err) => tracing::warn!(server = %cfg.label(), "自动连接失败: {err}"),
                }
            }
        });
    }
}

// ---------------------------------------------------------------- 引导与会话

async fn bootstrap(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
) -> Json<Value> {
    let mut conn_info = Value::Null;
    let mut connected = false;
    if let Some(id) = sess.conn_id() {
        if let Some(conn) = state.manager.get(&id).await {
            connected = true;
            conn_info = json!({"label": conn.label, "target": conn.target});
        } else {
            sess.set_conn_id(None);
        }
    }
    Json(json!({
        "ok": true,
        "csrf": sess.csrf,
        "version": state.opts.version,
        "connected": connected,
        "connection": conn_info,
        "profiles": profiles_payload(&state),
        "defaultUser": store::current_user(),
        "knownHostsPath": state.opts.known_hosts_path.to_string_lossy(),
        "platform": std::env::consts::OS,
        "settings": state.settings.get(),
        "paths": local_paths(&state),
    }))
}

/// 本机数据文件位置（只读展示，不返回文件内容）。
fn local_paths(state: &AppState) -> Value {
    json!({
        "profiles": state.profiles.path().to_string_lossy(),
        "secrets": state.secrets.path().to_string_lossy(),
        "audit": state.audit.path().to_string_lossy(),
        "settings": state.settings.path().to_string_lossy(),
        "secrets": state.secrets.path().to_string_lossy(),
        "knownHosts": state.opts.known_hosts_path.to_string_lossy(),
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectRequest {
    #[serde(default)]
    name: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    user: String,
    #[serde(default)]
    key_path: String,
    /// 粘贴的私钥文本；为空时若提供 profileName 则读取已保存凭据。
    #[serde(default)]
    key_text: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    passphrase: String,
    /// 已保存配置名称，用于复用 secrets.json 中的密码/私钥。
    #[serde(default)]
    profile_name: String,
    #[serde(default)]
    trust: bool,
    #[serde(default)]
    trust_action: Option<String>,
}

fn valid_host_pattern(host: &str) -> bool {
    !host.is_empty()
        && host.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '%' | '-' | '[' | ']')
        })
}

async fn connect(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<ConnectRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;

    if let Some(action) = req.trust_action.as_deref() {
        return match action {
            "cancel_trust" => {
                sess.set_pending(None);
                Ok(Json(json!({"ok": true, "cancelled": true})))
            }
            "confirm_trust" | "confirm" => {
                let Some(mut cfg) = sess.pending() else {
                    return Err(ApiError::bad("没有待确认的主机密钥，请重新填写连接信息"));
                };
                cfg.trust_new_host_key = true;
                sess.set_pending(None);
                finish_connect(&state, &sess, cfg).await
            }
            _ => Err(ApiError::bad("未知的信任操作")),
        };
    }

    let host = req.host.trim().to_string();
    let user = req.user.trim().to_string();
    let mut password = req.password;
    let mut passphrase = req.passphrase;
    let mut key_text = req.key_text.trim().to_string();
    if !req.profile_name.trim().is_empty() {
        if let Some(secret) = state.secrets.get(req.profile_name.trim()) {
            if password.is_empty() {
                password = secret.password.unwrap_or_default();
            }
            if passphrase.is_empty() {
                passphrase = secret.key_passphrase.unwrap_or_default();
            }
            if key_text.is_empty() {
                key_text = secret.key_text.unwrap_or_default();
            }
        }
    }
    let port = req.port.unwrap_or(22);
    security::validate::validate_port(port).map_err(ApiError::bad)?;
    if !valid_host_pattern(&host) {
        return Err(ApiError::bad("请填写合法的服务器地址（IP 或域名）"));
    }
    if user.is_empty() {
        return Err(ApiError::bad("请填写登录用户名"));
    }
    let cfg = ConnectConfig {
        name: req.name.trim().to_string(),
        host,
        port,
        user,
        key_path: req.key_path.trim().to_string(),
        key_text,
        password,
        passphrase,
        trust_new_host_key: req.trust,
    };
    cfg.validate().map_err(ApiError::bad)?;
    finish_connect(&state, &sess, cfg).await
}

async fn finish_connect(state: &AppState, sess: &Session, cfg: ConnectConfig) -> ApiResult {
    match state.manager.connect(&cfg).await {
        Ok(conn) => {
            sess.set_conn_id(Some(conn.id.clone()));
            sess.set_pending(None);
            record(state, sess, Some(&conn), "connect", &cfg.label(), "成功");
            Ok(Json(json!({
                "ok": true,
                "connected": true,
                "connection": {"label": conn.label, "target": conn.target},
                "notice": notice("success", &format!("已连接 {}", cfg.label()), "SSH 会话已建立并缓存，后续操作复用该连接。"),
            })))
        }
        Err(ConnectError::UnknownHostKey {
            host,
            key_type,
            fingerprint,
        }) => {
            let message = ConnectError::UnknownHostKey {
                host: host.clone(),
                key_type: key_type.clone(),
                fingerprint: fingerprint.clone(),
            }
            .message();
            sess.set_pending(Some(cfg.clone()));
            record(
                state,
                sess,
                None,
                "connect",
                &cfg.label(),
                "未知主机密钥，等待用户确认",
            );
            Ok(Json(json!({
                "ok": false,
                "code": "unknown_host_key",
                "error": message,
                "host": host,
                "keyType": key_type,
                "fingerprint": fingerprint,
            })))
        }
        Err(err) => {
            let message = err.message();
            record(
                state,
                sess,
                None,
                "connect",
                &cfg.label(),
                &format!("失败: {message}"),
            );
            Err(ApiError::bad(message))
        }
    }
}

async fn connect_trust(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let Some(mut cfg) = sess.pending() else {
        return Err(ApiError::bad("没有待确认的主机密钥，请重新填写连接信息"));
    };
    cfg.trust_new_host_key = true;
    sess.set_pending(None);
    finish_connect(&state, &sess, cfg).await
}

async fn disconnect(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    if let Some(id) = sess.conn_id() {
        state.manager.disconnect(&id).await;
        sess.set_conn_id(None);
    }
    Ok(Json(json!({
        "ok": true,
        "notice": notice("success", "已断开连接", ""),
    })))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveProfileRequest {
    #[serde(flatten)]
    profile: ProfileDescriptor,
    #[serde(default)]
    password: String,
    #[serde(default)]
    key_text: String,
    #[serde(default)]
    passphrase: String,
}

async fn profile_save(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<SaveProfileRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let profile = req.profile;
    let name = profile.name.trim().to_string();
    if name.is_empty() || profile.host.trim().is_empty() || profile.user.trim().is_empty() {
        return Err(ApiError::bad("名称、地址、用户名均不能为空"));
    }
    let mut profile = profile;
    profile.name = name.clone();
    profile.host = profile.host.trim().to_string();
    profile.user = profile.user.trim().to_string();
    profile.key_path = profile
        .key_path
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    profile.group = profile
        .group
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    profile.remark = profile
        .remark
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    profile.auth_method = if profile.auth_method == "key" {
        "key".into()
    } else {
        "password".into()
    };
    if profile.auth_method == "password" {
        profile.key_path = None;
    }
    let mut secret = state.secrets.get(&name).unwrap_or_default();
    if !req.password.is_empty() {
        secret.password = Some(req.password);
    }
    if !req.key_text.trim().is_empty() {
        secret.key_text = Some(req.key_text.trim().to_string());
    }
    if !req.passphrase.is_empty() {
        secret.key_passphrase = Some(req.passphrase);
    }
    if secret.has_any() {
        state.secrets.set(&name, secret).map_err(ApiError::from)?;
    }
    state.profiles.save(profile).map_err(ApiError::from)?;
    Ok(Json(json!({
        "ok": true,
        "profiles": profiles_payload(&state),
        "notice": {
            "kind": "success",
            "title": format!("已保存连接配置 {name}"),
            "message": "连接凭据已写入本机 secrets.json（仅当前用户可读）。",
        },
    })))
}

#[derive(Deserialize)]
struct NameRequest {
    name: String,
}

async fn profile_delete(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<NameRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    state
        .profiles
        .delete(req.name.trim())
        .map_err(ApiError::from)?;
    state
        .secrets
        .delete(req.name.trim())
        .map_err(ApiError::from)?;
    Ok(Json(json!({
        "ok": true,
        "profiles": profiles_payload(&state),
        "notice": notice("success", "已删除连接配置", req.name.trim()),
    })))
}

// ---------------------------------------------------------------- 服务器卡片

async fn servers_page(
    State(state): State<AppState>,
    Extension(_sess): Extension<Arc<Session>>,
) -> ApiResult {
    let mut servers = Vec::new();
    for profile in state.profiles.list() {
        let mut value = profile_json(&state, &profile);
        value["connected"] = json!(false);
        if let Some(secret) = state.secrets.get(&profile.name) {
            if let Some(cfg) = connect_config_for(&profile, Some(&secret)) {
                if let Some(conn) = state.manager.cached(&cfg).await {
                    value["connected"] = json!(true);
                    if let Ok(Ok(metrics)) = tokio::time::timeout(
                        Duration::from_millis(2500),
                        security::metrics::collect_metrics(&*conn),
                    )
                    .await
                    {
                        value["metrics"] = json!(metrics);
                    }
                }
            }
        }
        servers.push(value);
    }
    Ok(Json(json!({ "ok": true, "servers": servers })))
}

// ---------------------------------------------------------------- 总览

async fn dashboard(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
) -> ApiResult {
    let conn = connection_for(&state, &sess).await?;
    let conn: &Connection = &conn;
    let (info, ssh, f2b, fw) = tokio::join!(
        security::info::collect_info(conn),
        security::sshd::report_ssh(conn),
        security::fail2ban::report_fail2ban(conn),
        security::firewall::detect_firewall(conn),
    );
    let mut errors = Vec::new();
    let mut value = |name: &str, err: Option<String>| {
        if let Some(err) = err {
            errors.push(format!("{name}: {err}"));
        }
    };
    value("主机信息", info.as_ref().err().map(|e| e.to_string()));
    value("SSH 状态", ssh.as_ref().err().map(|e| e.to_string()));
    value("fail2ban", f2b.as_ref().err().map(|e| e.to_string()));
    value("防火墙", fw.as_ref().err().map(|e| e.to_string()));
    Ok(Json(json!({
        "ok": true,
        "info": info.ok(),
        "ssh": ssh.ok(),
        "fail2ban": f2b.ok(),
        "firewall": fw.ok(),
        "errors": errors,
    })))
}

// ---------------------------------------------------------------- 资源占用

async fn metrics_page(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
) -> ApiResult {
    let conn = connection_for(&state, &sess).await?;
    let metrics = security::metrics::collect_metrics(&*conn).await?;
    Ok(Json(json!({ "ok": true, "metrics": metrics })))
}

// ---------------------------------------------------------------- 用户管理

async fn users_page(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
) -> ApiResult {
    let conn = connection_for(&state, &sess).await?;
    let list = security::users::list_users(&*conn).await?;
    Ok(Json(json!({
        "ok": true,
        "users": list.users,
        "groups": list.groups,
    })))
}

#[derive(Deserialize)]
struct AddUserRequest {
    name: String,
    password: String,
    #[serde(default)]
    group: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_true")]
    can_login: bool,
}

fn default_true() -> bool {
    true
}

async fn user_add(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<AddUserRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let name = req.name.trim().to_string();
    let group = req.group.trim().to_string();
    let outcome = security::users::add_user(
        &*conn,
        security::users::AddUser {
            name: &name,
            password: &req.password,
            group: (!group.is_empty()).then_some(group.as_str()),
            description: &req.description,
            can_login: req.can_login,
        },
    )
    .await;
    match outcome {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "users.add", &name, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "用户已创建", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "users.add",
                &name,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

#[derive(Deserialize)]
struct UserPasswordRequest {
    name: String,
    password: String,
}

async fn user_password(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UserPasswordRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let name = req.name.trim().to_string();
    match security::users::set_password(&*conn, &name, &req.password).await {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "users.password", &name, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "密码已修改", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "users.password",
                &name,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

#[derive(Deserialize)]
struct UserLoginRequest {
    name: String,
    enable: bool,
}

async fn user_login(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UserLoginRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let name = req.name.trim().to_string();
    match security::users::set_login(&*conn, &name, req.enable).await {
        Ok(res) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "users.login",
                &format!("{name}={}", req.enable),
                "成功",
            );
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "登录状态已调整", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "users.login",
                &name,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

#[derive(Deserialize)]
struct UpdateUserRequest {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    group: Option<String>,
}

async fn user_update(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UpdateUserRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let name = req.name.trim().to_string();
    let group = req.group.unwrap_or_default();
    let group = group.trim();
    match security::users::update_user(
        &*conn,
        &name,
        &req.description,
        (!group.is_empty()).then_some(group),
    )
    .await
    {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "users.update", &name, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "用户已更新", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "users.update",
                &name,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

#[derive(Deserialize)]
struct DeleteUserRequest {
    name: String,
    #[serde(default)]
    force: bool,
}

async fn user_delete(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<DeleteUserRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let name = req.name.trim().to_string();
    match security::users::delete_user(&*conn, &name, req.force).await {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "users.delete", &name, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "用户已删除", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "users.delete",
                &name,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

#[derive(Deserialize)]
struct UserGroupRequest {
    name: String,
}

async fn user_group(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UserGroupRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let name = req.name.trim().to_string();
    match security::users::add_group(&*conn, &name).await {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "users.group", &name, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "用户组已创建", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "users.group",
                &name,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

async fn ssh_logins(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
) -> ApiResult {
    let conn = connection_for(&state, &sess).await?;
    let events = security::logins::login_events(&*conn).await?;
    Ok(Json(json!({ "ok": true, "events": events })))
}

// ---------------------------------------------------------------- SSH

async fn ssh_page(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
) -> ApiResult {
    let conn = connection_for(&state, &sess).await?;
    let status = security::sshd::report_ssh(&*conn).await;
    let backups = ssh_backups(&conn).await;
    let (status, error) = match status {
        Ok(status) => (Some(status), None),
        Err(err) => (None, Some(err.to_string())),
    };
    Ok(Json(json!({
        "ok": true,
        "status": status,
        "backups": backups,
        "error": error,
    })))
}

async fn ssh_backups(conn: &Connection) -> Vec<String> {
    let Ok(output) = conn
        .run(
            "sudo -n sh -c 'ls -1t /etc/ssh/sshd_config.guardshell-*.bak 2>/dev/null | head -n 20'",
        )
        .await
    else {
        return Vec::new();
    };
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToString::to_string)
        .collect()
}

#[derive(Deserialize)]
struct PortRequest {
    port: Option<i64>,
}

async fn ssh_port(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<PortRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let port = req
        .port
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| ApiError::bad("端口必须是 1-65535 之间的整数"))?;
    security::validate::validate_port(port).map_err(ApiError::bad)?;
    match security::sshd::change_ssh_port(&*conn, port).await {
        Ok(res) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "ssh.port",
                &port.to_string(),
                "成功",
            );
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "端口修改完成", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "ssh.port",
                &port.to_string(),
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

#[derive(Deserialize)]
struct AuthRequest {
    which: String,
    #[serde(default)]
    enable: bool,
    #[serde(default)]
    force: bool,
}

async fn ssh_auth(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<AuthRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let which = req.which.trim().to_string();
    let target = format!("{which}={}", req.enable);
    let outcome = match which.as_str() {
        "password" => security::sshd::set_password_auth(&*conn, req.enable, req.force).await,
        "pubkey" => security::sshd::set_pubkey_auth(&*conn, req.enable, req.force).await,
        _ => return Err(ApiError::bad("未知的认证方式")),
    };
    match outcome {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "ssh.auth", &target, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "认证方式调整完成", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "ssh.auth",
                &target,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

async fn ssh_restart(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    match security::sshd::restart_sshd(&*conn).await {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "ssh.restart", "-", "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "SSH 服务已重启", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "ssh.restart",
                "-",
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

#[derive(Deserialize)]
struct RestoreRequest {
    backup: String,
}

fn valid_backup_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/etc/ssh/sshd_config.guardshell-") else {
        return false;
    };
    let Some(stamp) = rest.strip_suffix(".bak") else {
        return false;
    };
    let bytes = stamp.as_bytes();
    bytes.len() == 15
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b'-'
        && bytes[9..].iter().all(u8::is_ascii_digit)
}

async fn ssh_restore(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<RestoreRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let backup = req.backup.trim().to_string();
    if !valid_backup_path(&backup) {
        return Err(ApiError::bad("非法的备份路径"));
    }
    match security::sshd::restore_sshd_backup(&*conn, &backup).await {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "ssh.restore", &backup, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "配置已恢复", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "ssh.restore",
                &backup,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

// ---------------------------------------------------------------- fail2ban

async fn fail2ban_page(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
) -> ApiResult {
    let conn = connection_for(&state, &sess).await?;
    let status = security::fail2ban::report_fail2ban(&*conn).await;
    let (status, error) = match status {
        Ok(status) => (Some(status), None),
        Err(err) => (None, Some(err.to_string())),
    };
    Ok(Json(json!({
        "ok": true,
        "status": status,
        "error": error,
    })))
}

async fn fail2ban_install(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    match security::fail2ban::install_fail2ban(&*conn).await {
        Ok(res) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "fail2ban.install",
                "fail2ban",
                "成功",
            );
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "Fail2ban 已启用", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "fail2ban.install",
                "fail2ban",
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

#[derive(Deserialize)]
struct JailIpRequest {
    #[serde(default)]
    jail: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    force: bool,
}

async fn fail2ban_docker_fix(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    match security::fail2ban::fix_docker_action(&*conn).await {
        Ok(res) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "fail2ban.docker_fix",
                "DOCKER-USER",
                "成功",
            );
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "Docker 封禁已修复", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "fail2ban.docker_fix",
                "DOCKER-USER",
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

async fn fail2ban_ban(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<JailIpRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let jail = req.jail.trim().to_string();
    let ip = req.ip.trim().to_string();
    let target = format!("{jail} {ip}");
    match security::fail2ban::ban_ip(&*conn, &jail, &ip, req.force).await {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "fail2ban.ban", &target, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "封禁完成", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "fail2ban.ban",
                &target,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

async fn fail2ban_unban(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<JailIpRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let jail = req.jail.trim().to_string();
    let ip = req.ip.trim().to_string();
    let target = format!("{jail} {ip}");
    match security::fail2ban::unban_ip(&*conn, &jail, &ip).await {
        Ok(res) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "fail2ban.unban",
                &target,
                "成功",
            );
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "解封完成", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "fail2ban.unban",
                &target,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

#[derive(Deserialize)]
struct JailRequest {
    #[serde(default)]
    jail: String,
}

async fn fail2ban_unban_all(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<JailRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let jail = req.jail.trim().to_string();
    match security::fail2ban::unban_all(&*conn, &jail).await {
        Ok(res) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "fail2ban.unban-all",
                &jail,
                "成功",
            );
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "批量解封完成", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "fail2ban.unban-all",
                &jail,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

#[derive(Deserialize)]
struct ParamRequest {
    #[serde(default)]
    jail: String,
    #[serde(default)]
    param: String,
    #[serde(default)]
    value: String,
}

async fn fail2ban_param(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<ParamRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let jail = req.jail.trim().to_string();
    let param = req.param.trim().to_string();
    let value = req.value.trim().to_string();
    let target = format!("{jail} {param}={value}");
    match security::fail2ban::set_fail2ban_param(&*conn, &jail, &param, &value).await {
        Ok(res) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "fail2ban.param",
                &target,
                "成功",
            );
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "参数调整完成", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "fail2ban.param",
                &target,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

#[derive(Deserialize)]
struct WhitelistRequest {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    action: String,
}

async fn fail2ban_whitelist(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<WhitelistRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let ip = req.ip.trim().to_string();
    let action = req.action.trim().to_string();
    let outcome = match action.as_str() {
        "add" => security::fail2ban::add_whitelist(&*conn, &ip).await,
        "remove" => security::fail2ban::remove_whitelist(&*conn, &ip).await,
        _ => return Err(ApiError::bad("未知的白名单操作")),
    };
    let audit_action = format!("fail2ban.whitelist.{action}");
    match outcome {
        Ok(res) => {
            record(&state, &sess, Some(&conn), &audit_action, &ip, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "白名单更新完成", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                &audit_action,
                &ip,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

// ---------------------------------------------------------------- 防火墙

async fn firewall_page(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
) -> ApiResult {
    let conn = connection_for(&state, &sess).await?;
    let status = security::firewall::detect_firewall(&*conn).await;
    let (status, error) = match status {
        Ok(status) => (Some(status), None),
        Err(err) => (None, Some(err.to_string())),
    };
    Ok(Json(json!({
        "ok": true,
        "status": status,
        "error": error,
    })))
}

#[derive(Deserialize)]
struct IpRequest {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    force: bool,
}

async fn firewall_block(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<IpRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let ip = req.ip.trim().to_string();
    match security::firewall::block_ip(&*conn, &ip, req.force).await {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "firewall.block", &ip, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "封禁完成", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "firewall.block",
                &ip,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

async fn firewall_unblock(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<IpRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let ip = req.ip.trim().to_string();
    match security::firewall::unblock_ip(&*conn, &ip).await {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "firewall.unblock", &ip, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "已解除封禁", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "firewall.unblock",
                &ip,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

async fn firewall_allow(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<IpRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let ip = req.ip.trim().to_string();
    match security::firewall::allow_ip(&*conn, &ip).await {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "firewall.allow", &ip, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "已加入白名单", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "firewall.allow",
                &ip,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

async fn firewall_disallow(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<IpRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let ip = req.ip.trim().to_string();
    match security::firewall::disallow_ip(&*conn, &ip).await {
        Ok(res) => {
            record(&state, &sess, Some(&conn), "firewall.disallow", &ip, "成功");
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "已取消放行", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "firewall.disallow",
                &ip,
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

async fn firewall_persist(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    match security::firewall::persist_iptables(&*conn).await {
        Ok(res) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "firewall.persist",
                "iptables",
                "成功",
            );
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "规则已持久化", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "firewall.persist",
                "iptables",
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

async fn firewall_port(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<PortRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let port = req
        .port
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| ApiError::bad("端口必须是 1-65535 之间的整数"))?;
    security::validate::validate_port(port).map_err(ApiError::bad)?;
    match security::firewall::open_firewall_port(&*conn, port).await {
        Ok(res) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "firewall.port",
                &port.to_string(),
                "成功",
            );
            Ok(Json(json!({
                "ok": true,
                "result": result_json(&res),
                "notice": notice_from_result("success", "端口已开放", &res),
            })))
        }
        Err(err) => {
            record(
                &state,
                &sess,
                Some(&conn),
                "firewall.port",
                &port.to_string(),
                &format!("失败: {err}"),
            );
            Err(err.into())
        }
    }
}

// ---------------------------------------------------------------- 终端

const TERMINAL_MAX_OUTPUT: usize = 128 << 10;
/// 交互式终端命令的最长运行时间（用户输入与确认需要足够时间）。
const TERMINAL_TIMEOUT: Duration = Duration::from_secs(600);
const TERMINAL_INPUT_MAX: usize = 16 << 10;

#[derive(Deserialize)]
struct CommandRequest {
    #[serde(default)]
    command: String,
}

#[derive(Deserialize)]
struct TerminalWsQuery {
    cols: Option<u32>,
    rows: Option<u32>,
}

#[derive(Deserialize)]
struct TerminalClientMsg {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    data: Option<String>,
    cols: Option<u32>,
    rows: Option<u32>,
}

/// 交互式终端：WebSocket 承载二进制 PTY 输出与 JSON 控制帧。
/// 客户端 -> 服务端：`{"type":"input","data":"…"}`、
/// `{"type":"resize","cols":120,"rows":32}`。
/// 服务端 -> 客户端：二进制帧为 PTY 原始字节；文本帧仅用于
/// `{"type":"error","message":"…"}` 控制消息。
async fn terminal_ws(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    Query(query): Query<TerminalWsQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let expected_http = format!("http://{host}");
    let expected_https = format!("https://{host}");
    if origin.is_empty() || (origin != expected_http && origin != expected_https) {
        return Err(ApiError {
            status: StatusCode::FORBIDDEN,
            message: "非法的 WebSocket 来源".into(),
            code: Some("forbidden_origin"),
        });
    }
    let conn = connection_for(&state, &sess).await?;
    let cols = query.cols.unwrap_or(120).clamp(20, 400);
    let rows = query.rows.unwrap_or(32).clamp(5, 200);
    let channel = conn
        .open_shell(cols, rows)
        .await
        .map_err(|e| ApiError::internal(format!("打开交互终端失败：{e}")))?;
    Ok(ws
        .max_message_size(1 << 20)
        .on_upgrade(move |socket| terminal_socket(socket, channel, state, sess, conn)))
}

async fn terminal_socket(
    socket: WebSocket,
    mut channel: russh::Channel<russh::client::Msg>,
    state: AppState,
    sess: Arc<Session>,
    conn: Arc<Connection>,
) {
    let (mut tx, mut rx) = socket.split();
    let mut outcome = "已结束";
    'outer: loop {
        tokio::select! {
            msg = channel.wait() => {
                match msg {
                    Some(russh::ChannelMsg::Data { data }) => {
                        if tx.send(WsMessage::Binary(data)).await.is_err() {
                            break 'outer;
                        }
                    }
                    Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                        if tx.send(WsMessage::Binary(data)).await.is_err() {
                            break 'outer;
                        }
                    }
                    Some(russh::ChannelMsg::Eof)
                    | Some(russh::ChannelMsg::Close)
                    | Some(russh::ChannelMsg::ExitStatus { .. })
                    | None => break 'outer,
                    _ => {}
                }
            }
            incoming = rx.next() => {
                match incoming {
                    Some(Ok(WsMessage::Text(text))) => {
                        let Ok(msg) = serde_json::from_str::<TerminalClientMsg>(&text) else {
                            continue;
                        };
                        match msg.kind.as_str() {
                            "input" => {
                                let data = msg.data.unwrap_or_default();
                                if data.len() > TERMINAL_INPUT_MAX {
                                    continue;
                                }
                                if data.is_empty() {
                                    continue;
                                }
                                if channel.data_bytes(data.into_bytes()).await.is_err() {
                                    break 'outer;
                                }
                            }
                            "resize" => {
                                let cols = msg.cols.unwrap_or(120).clamp(20, 400);
                                let rows = msg.rows.unwrap_or(32).clamp(5, 200);
                                if channel.window_change(cols, rows, 0, 0).await.is_err() {
                                    break 'outer;
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(WsMessage::Binary(data))) => {
                        if data.len() <= TERMINAL_INPUT_MAX
                            && channel.data_bytes(data.to_vec()).await.is_err()
                        {
                            break 'outer;
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | None => break 'outer,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => {
                        outcome = "连接异常";
                        break 'outer;
                    }
                }
            }
        }
    }
    record(
        &state,
        &sess,
        Some(&conn),
        "terminal.session",
        &conn.target,
        if outcome == "连接异常" {
            "异常"
        } else {
            "成功"
        },
    );
}

async fn terminal_run(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CommandRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let command = req.command.trim().to_string();
    let (mut output, failed) = match security::info::run_command(&*conn, &command).await {
        Ok(out) => (out, false),
        Err(err) => (format!("{}\n\n[错误] {err}", err.output()), true),
    };
    let mut truncated = false;
    if output.len() > TERMINAL_MAX_OUTPUT {
        let mut cut = TERMINAL_MAX_OUTPUT;
        while !output.is_char_boundary(cut) {
            cut -= 1;
        }
        output.truncate(cut);
        output.push_str("\n\n…（输出已截断）");
        truncated = true;
    }
    record(
        &state,
        &sess,
        Some(&conn),
        "terminal.run",
        &command,
        if failed { "失败" } else { "成功" },
    );
    Ok(Json(json!({
        "ok": true,
        "command": command,
        "output": output,
        "failed": failed,
        "truncated": truncated,
    })))
}

/// 终端实时输出：POST 请求携带命令，响应为 NDJSON 事件流。
/// 事件类型：`{"type":"start","session":"…"}`、
/// `{"type":"data","stream":"stdout|stderr","text":"…"}`、
/// `{"type":"truncated"}`、`{"type":"error","message":"…"}`、
/// `{"type":"done","failed":false,"truncated":false,"exitStatus":0}`。
async fn terminal_stream(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CommandRequest>,
) -> Result<Response, ApiError> {
    require_csrf(&sess, &headers)?;
    let conn = connection_for(&state, &sess).await?;
    let command = req.command.trim().to_string();
    if command.is_empty() {
        return Err(ApiError::bad("命令不能为空"));
    }
    if command.len() > 4096 {
        return Err(ApiError::bad("命令过长（最多 4096 字符）"));
    }

    // 为本次终端命令分配交互令牌，前端通过 /api/terminal/input 向命令
    // 的 stdin 写入响应（sudo 密码、y/n 确认、read 输入等）。
    let term_token = new_token();
    let input_key = format!("{}:{}", sess.id, term_token);
    let (input_tx, input_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
    {
        let mut inputs = state.term_inputs.lock().unwrap_or_else(|e| e.into_inner());
        inputs.insert(input_key.clone(), input_tx);
    }

    let (line_tx, line_rx) = tokio::sync::mpsc::channel::<String>(64);
    let _ = line_tx.try_send(json!({"type": "start", "session": term_token}).to_string() + "\n");
    let task_state = state.clone();
    let task_sess = sess.clone();
    let task_conn = conn.clone();
    let task_cmd = command.clone();

    tokio::spawn(async move {
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<StreamEvent>(64);
        let forward_tx = line_tx.clone();
        let forward = tokio::spawn(async move {
            let mut truncated = false;
            while let Some(event) = ev_rx.recv().await {
                let line = match event {
                    StreamEvent::Data { stderr, text } => json!({
                        "type": "data",
                        "stream": if stderr { "stderr" } else { "stdout" },
                        "text": text,
                    })
                    .to_string(),
                    StreamEvent::Truncated => {
                        truncated = true;
                        json!({"type": "truncated"}).to_string()
                    }
                };
                if forward_tx.send(line + "\n").await.is_err() {
                    break;
                }
            }
            truncated
        });

        let result = task_conn
            .run_stream(
                &task_cmd,
                TERMINAL_MAX_OUTPUT,
                TERMINAL_TIMEOUT,
                ev_tx,
                input_rx,
            )
            .await;
        let truncated = forward.await.unwrap_or(false);

        let (failed, output, message, status) = match result {
            Ok(res) => (false, res.output, None, None),
            Err(ExecError::Command { output, status }) => (true, output, None, Some(status)),
            Err(ExecError::Timeout(secs)) => (
                true,
                String::new(),
                Some(format!("远端命令超时（{secs} 秒）")),
                None,
            ),
            Err(ExecError::Transport(msg)) => (true, String::new(), Some(msg), None),
        };
        if let Some(msg) = &message {
            let line = json!({"type": "error", "message": msg}).to_string();
            let _ = line_tx.send(line + "\n").await;
        }
        let mut done = json!({
            "type": "done",
            "command": task_cmd,
            "failed": failed,
            "truncated": truncated || (output.len() > TERMINAL_MAX_OUTPUT),
            "exitStatus": status,
        });
        if message.is_none() {
            done["output"] = json!(output);
        }
        let _ = line_tx.send(done.to_string() + "\n").await;
        record(
            &task_state,
            &task_sess,
            Some(&task_conn),
            "terminal.run",
            &task_cmd,
            if failed { "失败" } else { "成功" },
        );
    });

    // 客户端断开或正常结束时移除输入通道；输入通道关闭也会中止远端命令。
    struct TerminalInputGuard {
        inputs: Arc<StdMutex<HashMap<String, tokio::sync::mpsc::Sender<Vec<u8>>>>>,
        key: String,
    }
    impl Drop for TerminalInputGuard {
        fn drop(&mut self) {
            if let Ok(mut inputs) = self.inputs.lock() {
                inputs.remove(&self.key);
            }
        }
    }
    let guard = TerminalInputGuard {
        inputs: state.term_inputs.clone(),
        key: input_key,
    };
    let body_stream = stream::unfold((line_rx, guard), |(mut rx, guard)| async move {
        rx.recv()
            .await
            .map(|line| (Ok::<Bytes, std::io::Error>(Bytes::from(line)), (rx, guard)))
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(body_stream))
        .map_err(|e| ApiError::internal(format!("构建终端输出流失败: {e}")))
}

#[derive(Deserialize)]
struct TerminalInputRequest {
    #[serde(default)]
    session: String,
    #[serde(default)]
    data: String,
}

/// 向正在运行的终端命令写入输入。前端回车提交一行文本，或发送 Ctrl+C
/// (`\u{3}`)、Ctrl+D (`\u{4}`)、Tab 等控制字符。
async fn terminal_input(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<TerminalInputRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    if req.session.is_empty() {
        return Err(ApiError::bad("终端会话无效"));
    }
    if req.data.len() > TERMINAL_INPUT_MAX {
        return Err(ApiError::bad("终端输入过长"));
    }
    let key = format!("{}:{}", sess.id, req.session);
    let sender = {
        let inputs = state.term_inputs.lock().unwrap_or_else(|e| e.into_inner());
        inputs.get(&key).cloned()
    };
    let Some(sender) = sender else {
        return Err(ApiError::bad("终端会话不存在或已结束"));
    };
    sender
        .send(req.data.into_bytes())
        .await
        .map_err(|_| ApiError::bad("终端会话已结束"))?;
    Ok(Json(json!({"ok": true})))
}

// ---------------------------------------------------------------- SFTP

async fn sftp_client_for(
    state: &AppState,
    sess: &Session,
) -> Result<(Arc<Connection>, SftpClient), ApiError> {
    let conn = connection_for(state, sess).await?;
    let client = SftpClient::new(&conn)
        .await
        .map_err(|e| ApiError::bad(format!("SFTP 会话失败: {e}")))?;
    Ok((conn, client))
}

#[derive(Deserialize, Default)]
struct PathQuery {
    #[serde(default)]
    path: String,
}

async fn sftp_list(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    Query(query): Query<PathQuery>,
) -> ApiResult {
    let (_conn, client) = sftp_client_for(&state, &sess).await?;
    let home = client
        .getwd()
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?;
    let target = if query.path.trim().is_empty() {
        home
    } else {
        filemgr::clean_remote_path(&query.path).map_err(ApiError::bad)?
    };
    let entries = client
        .list(&target)
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?;
    client.close().await;
    let crumbs = build_crumbs(&target);
    let parent = if target == "/" {
        String::new()
    } else {
        filemgr::parent_path(&target)
    };
    Ok(Json(json!({
        "ok": true,
        "path": target,
        "parent": parent,
        "crumbs": crumbs,
        "entries": entries,
    })))
}

fn build_crumbs(path: &str) -> Vec<Value> {
    let mut crumbs = vec![json!({"name": "/", "path": "/"})];
    if path == "/" || path.is_empty() {
        return crumbs;
    }
    let mut current = String::new();
    for seg in path.trim_matches('/').split('/') {
        if seg.is_empty() {
            continue;
        }
        current.push('/');
        current.push_str(seg);
        crumbs.push(json!({"name": seg, "path": current}));
    }
    crumbs
}

async fn sftp_view(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    Query(query): Query<PathQuery>,
) -> ApiResult {
    let (_conn, client) = sftp_client_for(&state, &sess).await?;
    let clean = filemgr::clean_remote_path(&query.path)
        .map_err(|_| ApiError::bad("缺少有效的绝对文件路径"))?;
    let preview = client
        .preview(&clean, filemgr::DEFAULT_PREVIEW_BYTES)
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?;
    let can_edit = !preview.binary
        && !preview.too_large
        && !preview.truncated
        && preview.text.len() as u64 <= filemgr::MAX_EDIT_BYTES;
    client.close().await;
    Ok(Json(json!({
        "ok": true,
        "path": clean,
        "preview": preview,
        "canEdit": can_edit,
        "editLimit": filemgr::MAX_EDIT_BYTES,
    })))
}

async fn sftp_download(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    Query(query): Query<PathQuery>,
) -> Result<Response, ApiError> {
    let clean = filemgr::clean_remote_path(&query.path).map_err(ApiError::bad)?;
    let (_conn, client) = sftp_client_for(&state, &sess).await?;
    let (file, size) = client
        .open_read(&clean)
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?;
    let name = filemgr::base_name(&clean);
    let encoded = percent_encode(name.as_bytes(), NON_ALPHANUMERIC).to_string();
    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename*=UTF-8''{encoded}"),
        )
        .header(header::CONTENT_LENGTH, size)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(body)
        .map_err(|e| ApiError::internal(format!("构建下载响应失败: {e}")))?;
    Ok(response)
}

async fn sftp_test(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let (conn, client) = sftp_client_for(&state, &sess).await?;
    let cwd = client
        .getwd()
        .await
        .map_err(|e| ApiError::bad(format!("SFTP 测试失败: {e}")))?;
    let entries = client
        .list(&cwd)
        .await
        .map_err(|e| ApiError::bad(format!("SFTP 测试失败: {e}")))?;
    client.close().await;
    record(&state, &sess, Some(&conn), "sftp.test", &cwd, "成功");
    Ok(Json(json!({
        "ok": true,
        "notice": {
            "kind": "success",
            "title": "SFTP 会话建立成功",
            "message": format!("当前目录 {cwd}，共 {} 个条目。可浏览、上传、下载、重命名、删除与在线编辑。", entries.len()),
        },
    })))
}

async fn sftp_upload(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    multipart: Result<Multipart, MultipartRejection>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let mut multipart = multipart
        .map_err(|e| ApiError::bad(format!("无法解析上传内容（可能超过 100 MiB 限制）：{e}")))?;
    let mut dir = String::new();
    let mut overwrite = false;
    let mut file_name = String::new();
    let mut data: Option<Vec<u8>> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad(format!("读取上传内容失败: {e}")))?
    {
        match field.name().unwrap_or("") {
            "path" => dir = field.text().await.unwrap_or_default(),
            "overwrite" => {
                overwrite = matches!(
                    field.text().await.unwrap_or_default().as_str(),
                    "on" | "true" | "1"
                )
            }
            "file" => {
                file_name = field.file_name().unwrap_or("").to_string();
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| ApiError::bad(format!("读取上传文件失败: {e}")))?;
                data = Some(bytes.to_vec());
            }
            _ => {}
        }
    }
    let dir = filemgr::clean_remote_path(&dir).map_err(ApiError::bad)?;
    let Some(data) = data else {
        return Err(ApiError::bad("请选择要上传的文件"));
    };
    if data.len() as u64 > filemgr::MAX_UPLOAD_BYTES {
        return Err(ApiError::bad("文件超过 100 MiB 上限"));
    }
    let name = filemgr::base_name(&file_name.replace('\\', "/"));
    let target = filemgr::join_remote(&dir, &name).map_err(ApiError::bad)?;
    let (conn, client) = sftp_client_for(&state, &sess).await?;
    let written = client
        .upload(&target, &data, overwrite)
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?;
    client.close().await;
    record(
        &state,
        &sess,
        Some(&conn),
        "sftp.upload",
        &target,
        &format!("成功（{written} 字节）"),
    );
    Ok(Json(json!({
        "ok": true,
        "path": dir,
        "written": written,
        "notice": {
            "kind": "success",
            "title": "上传成功",
            "message": format!("{target}（{written} 字节）"),
        },
    })))
}

#[derive(Deserialize)]
struct RenameRequest {
    #[serde(default)]
    path: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    overwrite: bool,
}

async fn sftp_rename(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<RenameRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let old_path = filemgr::clean_remote_path(&req.path).map_err(ApiError::bad)?;
    let dir = filemgr::parent_path(&old_path);
    let new_path = filemgr::join_remote(&dir, &req.name).map_err(ApiError::bad)?;
    let (conn, client) = sftp_client_for(&state, &sess).await?;
    client
        .rename(&old_path, &new_path, req.overwrite)
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?;
    client.close().await;
    record(
        &state,
        &sess,
        Some(&conn),
        "sftp.rename",
        &format!("{old_path} → {new_path}"),
        "成功",
    );
    Ok(Json(json!({
        "ok": true,
        "notice": {
            "kind": "success",
            "title": "重命名完成",
            "message": format!("{old_path} → {new_path}"),
        },
    })))
}

#[derive(Deserialize)]
struct DeleteRequest {
    #[serde(default)]
    path: String,
    #[serde(default)]
    recursive: bool,
}

async fn sftp_delete(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<DeleteRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let clean = filemgr::clean_remote_path(&req.path).map_err(ApiError::bad)?;
    let (conn, client) = sftp_client_for(&state, &sess).await?;
    client
        .remove(&clean, req.recursive)
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?;
    client.close().await;
    record(&state, &sess, Some(&conn), "sftp.delete", &clean, "成功");
    Ok(Json(json!({
        "ok": true,
        "notice": {
            "kind": "success",
            "title": "删除完成",
            "message": clean,
        },
    })))
}

#[derive(Deserialize)]
struct MkdirRequest {
    #[serde(default)]
    path: String,
    #[serde(default)]
    name: String,
}

async fn sftp_mkdir(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<MkdirRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let dir = filemgr::clean_remote_path(&req.path).map_err(ApiError::bad)?;
    let target = filemgr::join_remote(&dir, &req.name).map_err(ApiError::bad)?;
    let (conn, client) = sftp_client_for(&state, &sess).await?;
    client
        .mkdir(&target)
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?;
    client.close().await;
    record(&state, &sess, Some(&conn), "sftp.mkdir", &target, "成功");
    Ok(Json(json!({
        "ok": true,
        "notice": {
            "kind": "success",
            "title": "文件夹已创建",
            "message": target,
        },
    })))
}

#[derive(Deserialize)]
struct SaveRequest {
    #[serde(default)]
    path: String,
    #[serde(default)]
    content: String,
}

async fn sftp_save(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<SaveRequest>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let clean = filemgr::clean_remote_path(&req.path).map_err(ApiError::bad)?;
    let (conn, client) = sftp_client_for(&state, &sess).await?;
    client
        .save_text(&clean, req.content.as_bytes())
        .await
        .map_err(|e| ApiError::bad(e.to_string()))?;
    client.close().await;
    record(
        &state,
        &sess,
        Some(&conn),
        "sftp.save",
        &clean,
        &format!("成功（{} 字节）", req.content.len()),
    );
    Ok(Json(json!({
        "ok": true,
        "notice": {
            "kind": "success",
            "title": "保存成功",
            "message": format!("{clean}（{} 字节）", req.content.len()),
        },
    })))
}

// ---------------------------------------------------------------- 软件设置

async fn settings_page(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "settings": state.settings.get(),
        "paths": local_paths(&state),
        "version": state.opts.version,
    }))
}

async fn settings_save(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<AppSettings>,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let saved = state.settings.save(req)?;
    record(&state, &sess, None, "settings.save", "软件设置", "成功");
    Ok(Json(json!({
        "ok": true,
        "settings": saved,
        "paths": local_paths(&state),
        "notice": {"kind": "success", "title": "设置已保存", "steps": ["界面偏好写入本机 settings.json。"]},
    })))
}

async fn settings_reset(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
    headers: HeaderMap,
) -> ApiResult {
    require_csrf(&sess, &headers)?;
    let settings = state.settings.reset()?;
    record(&state, &sess, None, "settings.reset", "软件设置", "成功");
    Ok(Json(json!({
        "ok": true,
        "settings": settings,
        "paths": local_paths(&state),
        "notice": {"kind": "success", "title": "已恢复默认设置", "steps": ["主题、密度、默认页面与刷新间隔已重置。"]},
    })))
}

// ---------------------------------------------------------------- 审计

async fn audit_page(
    State(state): State<AppState>,
    Extension(sess): Extension<Arc<Session>>,
) -> Json<Value> {
    let entries = state.audit.recent(200);
    let mut conn_label = Value::Null;
    if let Some(id) = sess.conn_id() {
        if let Some(conn) = state.manager.get(&id).await {
            conn_label = json!(conn.target);
        }
    }
    Json(json!({
        "ok": true,
        "entries": entries,
        "profiles": state.profiles.list(),
        "connection": conn_label,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_paths() {
        assert!(valid_backup_path(
            "/etc/ssh/sshd_config.guardshell-20260101-010203.bak"
        ));
        assert!(!valid_backup_path("/etc/ssh/sshd_config.bak"));
        assert!(!valid_backup_path(
            "/etc/ssh/../sshd_config.guardshell-20260101-010203.bak"
        ));
    }

    #[test]
    fn loopback_hosts() {
        assert!(is_loopback_host("127.0.0.1:8787"));
        assert!(is_loopback_host("localhost:8787"));
        assert!(is_loopback_host("[::1]:8787"));
        assert!(!is_loopback_host("example.com:8787"));
    }

    #[test]
    fn crumbs() {
        let crumbs = build_crumbs("/home/user");
        assert_eq!(crumbs.len(), 3);
        assert_eq!(crumbs[2]["path"], "/home/user");
    }

    #[test]
    fn save_profile_request_reads_camel_case_credentials() {
        let raw = serde_json::json!({
            "name": "k",
            "host": "127.0.0.1",
            "port": 22,
            "user": "root",
            "authMethod": "key",
            "keyText": "-----BEGIN OPENSSH PRIVATE KEY-----",
            "passphrase": "pp",
            "group": "g",
            "remark": "r"
        });
        let req: SaveProfileRequest = serde_json::from_value(raw).unwrap();
        assert_eq!(req.profile.auth_method, "key");
        assert_eq!(req.profile.group.as_deref(), Some("g"));
        assert_eq!(req.key_text, "-----BEGIN OPENSSH PRIVATE KEY-----");
        assert_eq!(req.passphrase, "pp");
    }
}
