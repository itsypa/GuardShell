//! SSH 连接建立与 TOFU 主机指纹校验。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::{decode_secret_key, load_secret_key, PrivateKeyWithHashAlg};
use russh::{ChannelMsg, Disconnect};
use tokio::sync::Mutex;

use super::config::{expand_tilde, normalize_host, ConnectConfig};
use super::known_hosts::{self, HostKeyEntry};

/// 主机指纹信任模式。
#[derive(Clone, Debug)]
pub enum TrustMode {
    /// known_hosts 中已有记录，必须完全一致。
    Pinned(HostKeyEntry),
    /// 未记录：trust=false 时先报 UnknownHostKey，trust=true 时接受并写入。
    Tofu { trust: bool },
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("首次连接 {host}：服务器公钥类型 {key_type}，SHA256 指纹 {fingerprint}。请核对指纹后再信任。")]
    UnknownHostKey {
        host: String,
        key_type: String,
        fingerprint: String,
    },
    #[error(
        "主机指纹不一致：配置中为 {known}，服务器返回 {seen}。可能存在中间人攻击，请先人工核实。"
    )]
    HostKeyMismatch {
        host: String,
        known: String,
        seen: String,
    },
    #[error("{0}")]
    Message(String),
    #[error("读取私钥失败: {0}")]
    Key(String),
    #[error("认证失败：用户名、密码或私钥不正确")]
    Auth,
    #[error("连接超时（{0} 秒）")]
    Timeout(u64),
    #[error("SSH 错误: {0}")]
    Ssh(String),
}

impl ConnectError {
    pub fn message(&self) -> String {
        self.to_string()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HandlerError {
    #[error("首次连接 {host}：服务器公钥类型 {key_type}，SHA256 指纹 {fingerprint}。请核对指纹后再信任。")]
    UnknownHostKey {
        host: String,
        key_type: String,
        fingerprint: String,
    },
    #[error(
        "主机指纹不一致：配置中为 {known}，服务器返回 {seen}。可能存在中间人攻击，请先人工核实。"
    )]
    HostKeyMismatch { known: String, seen: String },
    #[error(transparent)]
    Ssh(#[from] russh::Error),
}

/// 供 `russh` 调用的客户端处理器。
pub struct ClientHandler {
    host: String,
    mode: TrustMode,
    seen: Arc<StdMutex<Option<HostKeyEntry>>>,
}

impl ClientHandler {
    pub fn new(host: String, mode: TrustMode, seen: Arc<StdMutex<Option<HostKeyEntry>>>) -> Self {
        Self { host, mode, seen }
    }
}

impl client::Handler for ClientHandler {
    type Error = HandlerError;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let public_key = server_public_key.public_key();
        let openssh = public_key
            .to_openssh()
            .map_err(|e| HandlerError::Ssh(russh::Error::from(e)))?;
        let entry = known_hosts::entry_from_openssh(&openssh).ok_or_else(|| {
            HandlerError::Ssh(russh::Error::from(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "无法解析服务器公钥",
            )))
        })?;
        *self.seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(entry.clone());
        match &self.mode {
            TrustMode::Pinned(known) => {
                if known.revoked {
                    return Err(HandlerError::HostKeyMismatch {
                        known: format!("{}（已在 known_hosts 标记为 @revoked）", known.fingerprint),
                        seen: entry.fingerprint,
                    });
                }
                if known.key_type == entry.key_type && known.key_base64 == entry.key_base64 {
                    Ok(true)
                } else {
                    Err(HandlerError::HostKeyMismatch {
                        known: known.fingerprint.clone(),
                        seen: entry.fingerprint,
                    })
                }
            }
            TrustMode::Tofu { trust } => {
                if *trust {
                    Ok(true)
                } else {
                    Err(HandlerError::UnknownHostKey {
                        host: self.host.clone(),
                        key_type: entry.key_type,
                        fingerprint: entry.fingerprint,
                    })
                }
            }
        }
    }
}

fn map_handler_error(err: HandlerError) -> ConnectError {
    match err {
        HandlerError::UnknownHostKey {
            host,
            key_type,
            fingerprint,
        } => ConnectError::UnknownHostKey {
            host,
            key_type,
            fingerprint,
        },
        HandlerError::HostKeyMismatch { known, seen } => ConnectError::HostKeyMismatch {
            host: String::new(),
            known,
            seen,
        },
        HandlerError::Ssh(err) => ConnectError::Ssh(err.to_string()),
    }
}

/// 已建立的 SSH 连接（每台主机一个，由 Manager 缓存）。
pub struct Connection {
    pub id: String,
    pub label: String,
    pub target: String,
    pub config: ConnectConfig,
    pub(crate) handle: Mutex<Handle<ClientHandler>>,
    pub(crate) last_used: StdMutex<std::time::Instant>,
    pub(crate) operation_timeout: Duration,
}

impl Connection {
    pub fn touch(&self) {
        *self.last_used.lock().unwrap_or_else(|e| e.into_inner()) = std::time::Instant::now();
    }

    pub fn idle_for(&self) -> Duration {
        self.last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
    }

    /// 在远端执行一条命令；stdout 与 stderr 按到达顺序合并。
    pub async fn run(&self, command: &str) -> Result<String, super::exec::ExecError> {
        self.run_stdin(command, None).await
    }

    pub async fn run_stdin(
        &self,
        command: &str,
        input: Option<&str>,
    ) -> Result<String, super::exec::ExecError> {
        self.touch();
        let mut handle = self.handle.lock().await;
        super::exec::run_command_with_input(&mut handle, command, input, self.operation_timeout)
            .await
    }

    /// 执行命令并把 stdout/stderr 增量写入 `events`，供终端实时展示。
    pub async fn run_stream(
        &self,
        command: &str,
        max_output: usize,
        timeout: std::time::Duration,
        events: tokio::sync::mpsc::Sender<super::exec::StreamEvent>,
        input: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> Result<super::exec::StreamResult, super::exec::ExecError> {
        self.touch();
        let mut handle = self.handle.lock().await;
        super::exec::run_command_stream(&mut handle, command, max_output, timeout, events, input)
            .await
    }

    /// 打开一个持久交互式 shell（xterm-256color PTY）。调用方负责驱动
    /// `ChannelMsg` 并在会话结束时丢弃 channel。
    pub async fn open_shell(
        &self,
        cols: u32,
        rows: u32,
    ) -> Result<russh::Channel<client::Msg>, super::exec::ExecError> {
        self.touch();
        let handle = self.handle.lock().await;
        let channel = handle.channel_open_session().await?;
        channel
            .request_pty(false, "xterm-256color", cols, rows, 0, 0, &[])
            .await?;
        channel.request_shell(false).await?;
        Ok(channel)
    }

    /// 打开一个 SFTP 子系统会话。
    pub async fn open_sftp(
        &self,
    ) -> Result<russh_sftp::client::SftpSession, super::exec::ExecError> {
        self.touch();
        let handle = self.handle.lock().await;
        super::exec::open_sftp(&handle).await
    }

    pub async fn disconnect(&self) {
        let handle = self.handle.lock().await;
        let _ = handle
            .disconnect(Disconnect::ByApplication, "GuardShell disconnect", "en")
            .await;
    }
}

/// 建立连接并完成认证。`known_hosts_path` 用于查找与写入主机密钥。
pub async fn connect(
    cfg: &ConnectConfig,
    known_hosts_path: &Path,
    operation_timeout: Duration,
) -> Result<Arc<Connection>, ConnectError> {
    cfg.validate().map_err(ConnectError::Message)?;
    let host = normalize_host(&cfg.host);
    let existing = known_hosts::lookup(known_hosts_path, &host);

    let mode = match existing {
        Some(entry) => TrustMode::Pinned(entry),
        None => TrustMode::Tofu {
            trust: cfg.trust_new_host_key,
        },
    };
    let seen: Arc<StdMutex<Option<HostKeyEntry>>> = Arc::new(StdMutex::new(None));

    let client_config = Arc::new(client::Config {
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    });

    let addrs = (cfg.host.trim().to_string(), cfg.port);
    let handler = ClientHandler::new(host.clone(), mode.clone(), seen.clone());
    let timeout = Duration::from_secs(20);

    let mut handle =
        match tokio::time::timeout(timeout, client::connect(client_config, addrs, handler)).await {
            Err(_) => return Err(ConnectError::Timeout(timeout.as_secs())),
            Ok(Err(err)) => return Err(map_handler_error(err)),
            Ok(Ok(handle)) => handle,
        };

    // TOFU 首次信任：握手通过后写入 known_hosts（认证失败也保留，符合 OpenSSH 行为）。
    if matches!(mode, TrustMode::Tofu { trust: true }) {
        if let Some(entry) = seen.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            if let Err(err) = known_hosts::append(known_hosts_path, &host, &entry) {
                tracing::warn!("写入 known_hosts 失败: {err}");
            }
        }
    }

    // 认证：优先私钥，失败后尝试密码（与原 Go 版行为一致）。
    let key_path = expand_tilde(&cfg.key_path);
    let mut authenticated = false;
    if !cfg.key_text.trim().is_empty() {
        let passphrase = if cfg.passphrase.is_empty() {
            None
        } else {
            Some(cfg.passphrase.as_str())
        };
        let key = decode_secret_key(cfg.key_text.trim(), passphrase)
            .map_err(|e| ConnectError::Key(format!("内联私钥解析失败: {e}")))?;
        let rsa_hash = handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash);
        match handle
            .authenticate_publickey(cfg.user.trim().to_string(), key)
            .await
        {
            Ok(result) if result.success() => authenticated = true,
            Ok(_) => {}
            Err(err) => return Err(ConnectError::Ssh(err.to_string())),
        }
    } else if !key_path.trim().is_empty() {
        let passphrase = if cfg.passphrase.is_empty() {
            None
        } else {
            Some(cfg.passphrase.as_str())
        };
        let key = load_secret_key(PathBuf::from(&key_path), passphrase)
            .map_err(|e| ConnectError::Key(format!("{key_path}: {e}")))?;
        let rsa_hash = handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash);
        match handle
            .authenticate_publickey(cfg.user.trim().to_string(), key)
            .await
        {
            Ok(result) if result.success() => authenticated = true,
            Ok(_) => {}
            Err(err) => return Err(ConnectError::Ssh(err.to_string())),
        }
    }
    if !authenticated && !cfg.password.is_empty() {
        match handle
            .authenticate_password(cfg.user.trim().to_string(), cfg.password.clone())
            .await
        {
            Ok(result) if result.success() => authenticated = true,
            Ok(_) => {}
            Err(err) => return Err(ConnectError::Ssh(err.to_string())),
        }
    }
    if !authenticated {
        return Err(ConnectError::Auth);
    }

    let id = uuid_like(&cfg.cache_key(&known_hosts_path.to_string_lossy()));
    Ok(Arc::new(Connection {
        id,
        label: cfg.label(),
        target: cfg.target(),
        config: cfg.clone(),
        handle: Mutex::new(handle),
        last_used: StdMutex::new(std::time::Instant::now()),
        operation_timeout,
    }))
}

fn uuid_like(seed: &str) -> String {
    // 连接 ID 只需进程内唯一，取摘要前 16 位即可。
    seed.chars().take(16).collect()
}

/// 判断 `ChannelMsg::ExitStatus` 是否成功。
pub fn exit_success(msg: &ChannelMsg) -> Option<u32> {
    match msg {
        ChannelMsg::ExitStatus { exit_status } => Some(*exit_status),
        _ => None,
    }
}
