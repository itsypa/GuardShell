//! sshd 状态采集与加固操作。
//!
//! 本文件是 Go `internal/security/sshd.go` 的逐行为移植：
//! - 状态优先来自 `sshd -T`，失败时回退到 `/etc/ssh/sshd_config` 解析；
//! - 配置改写遵循 sshd 的「首次出现生效」语义，Match 块内的指令永不改写；
//! - 所有写入都有备份、语法校验（`sshd -t`）与失败回滚；
//! - 兼容 systemd / sysv / Ubuntu 24.04 的 `ssh.socket` 套接字激活模式。

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use super::runner::{
    backup_file, command_exists, read_file, remove_file_root, restore_file, run, run_bool,
    shell_quote, sudo_sh, write_file_root, OpResult, Runner, SecurityError,
};
use super::validate::validate_port;

const SSHD_CONFIG_PATH: &str = "/etc/ssh/sshd_config";
const SSHD_DROPIN_DIR: &str = "/etc/ssh/sshd_config.d";
const GUARDSHELL_DROPIN: &str = "/etc/ssh/sshd_config.d/00-guardshell.conf";
const SSH_SOCKET_DROPIN: &str = "/etc/systemd/system/ssh.socket.d/guardshell.conf";

/// SSH 服务当前状态快照。
#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SSHStatus {
    pub daemon_active: bool,
    pub socket_active: bool,
    /// 端口按数值升序排列。
    pub ports: Vec<u16>,
    /// 供 UI 直接展示的端口列表，形如 `22, 2222`。
    pub port: String,
    pub password_authentication: bool,
    pub pubkey_authentication: bool,
    pub permit_root_login: String,
    pub config_path: String,
    pub includes: Vec<String>,
    /// systemd / systemd-socket / sysv / unknown
    pub activation: String,
    pub unit: String,
    /// `sshd -T` 或配置文件解析。
    pub effective_from: String,
    pub warnings: Vec<String>,
}

impl SSHStatus {
    /// 便于 UI 展示。
    pub fn password_enabled(&self) -> bool {
        self.password_authentication
    }

    /// 按 sshd 默认值回填认证相关字段（`sshd -T` 不可用时使用）。
    fn fill_from_config(&mut self, dirs: &[SshdDirective]) {
        self.password_authentication = match global_first(dirs, "PasswordAuthentication") {
            Some(v) => v.eq_ignore_ascii_case("yes"),
            None => true, // sshd 默认 yes
        };
        self.pubkey_authentication = match global_first(dirs, "PubkeyAuthentication") {
            Some(v) => v.eq_ignore_ascii_case("yes"),
            None => true,
        };
        self.permit_root_login = match global_first(dirs, "PermitRootLogin") {
            Some(v) => v.to_string(),
            None => "prohibit-password".to_string(),
        };
    }
}

/// 一条 sshd 配置指令。
#[derive(Clone, Debug, Default)]
struct SshdDirective {
    key: String,
    value: String,
    /// 保留行号字段以对齐 Go 的 `Directive.Line`（当前仅用于排序/调试）。
    #[allow(dead_code)]
    line: usize,
    in_match: bool,
}

// --- 底层探测 ---

/// 定位远端 sshd 可执行文件。
async fn sshd_binary<R: Runner + ?Sized>(r: &R) -> Result<String, SecurityError> {
    for p in [
        "/usr/sbin/sshd",
        "/usr/local/sbin/sshd",
        "/sbin/sshd",
        "/usr/bin/sshd",
    ] {
        if let Ok(true) = run_bool(r, &format!("test -x {p}")).await {
            return Ok(p.to_string());
        }
    }
    if command_exists(r, "sshd").await {
        return Ok("sshd".to_string());
    }
    Err(SecurityError::Other("远端未找到 sshd 可执行文件".into()))
}

pub(super) async fn systemd_present<R: Runner + ?Sized>(r: &R) -> bool {
    command_exists(r, "systemctl").await
}

/// 判断 systemd 单元是否处于 active 状态（需要免密 sudo）。
async fn active_unit<R: Runner + ?Sized>(r: &R, unit: &str) -> bool {
    if !systemd_present(r).await {
        return false;
    }
    r.run(&format!(
        "sudo -n systemctl is-active --quiet {}",
        shell_quote(unit)
    ))
    .await
    .is_ok()
}

/// 同上，但不使用 sudo（普通用户也能查询 active 状态）。
pub(super) async fn active_unit_no_sudo<R: Runner + ?Sized>(r: &R, unit: &str) -> bool {
    if !systemd_present(r).await {
        return false;
    }
    r.run(&format!(
        "systemctl is-active --quiet {}",
        shell_quote(unit)
    ))
    .await
    .is_ok()
}

/// 通过 `systemctl show` 读取 socket 单元的监听端口。
async fn unit_listen_ports<R: Runner + ?Sized>(r: &R, unit: &str) -> Vec<u16> {
    match run(
        r,
        &format!(
            "systemctl show {} --property=Listen --value 2>/dev/null",
            shell_quote(unit)
        ),
    )
    .await
    {
        Ok(out) => extract_ports(&out),
        Err(_) => Vec::new(),
    }
}

/// 从任意文本中提取 `host:port` / `[::]:port` 形式的端口。
///
/// 等价于 Go 正则：
/// `(?i)(?:^|[^0-9])(?:\[[^\]]*\]:|:[0-9.:]*:|[0-9.]+:)([0-9]{1,5})(?:[^0-9]|$)`
fn extract_ports(s: &str) -> Vec<u16> {
    let bytes = s.as_bytes();
    let mut seen: HashSet<u16> = HashSet::new();
    let mut ports: Vec<u16> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        // 前缀部分：`^`（零宽，仅文本开头）或一个非数字字符。
        let mut prefix_ends: Vec<usize> = Vec::new();
        if i == 0 {
            prefix_ends.push(0);
        }
        if !bytes[i].is_ascii_digit() {
            prefix_ends.push(i + 1);
        }
        for addr_start in prefix_ends {
            if let Some(end) = match_port_at(bytes, addr_start) {
                let (port, next) = end;
                if port > 0 && !seen.contains(&port) {
                    seen.insert(port);
                    ports.push(port);
                }
                i = next;
                break;
            }
        }
        i += 1;
    }
    ports.sort_unstable();
    ports
}

/// 尝试在 `start` 处匹配地址形式 + 端口 + 结尾字符。
/// 返回 `(端口, 下一次扫描位置)`。
fn match_port_at(bytes: &[u8], start: usize) -> Option<(u16, usize)> {
    if start >= bytes.len() {
        return None;
    }
    let mut pos = None;
    // 形式一：`\[[^\]]*\]:`
    if bytes[start] == b'[' {
        let mut j = start + 1;
        while j < bytes.len() && bytes[j] != b']' {
            j += 1;
        }
        if j < bytes.len() && j + 1 < bytes.len() && bytes[j + 1] == b':' {
            pos = Some(j + 2);
        }
    }
    // 形式二：`:[0-9.:]*:` —— 取字符类连续段中最后一个冒号之后。
    if pos.is_none() && bytes[start] == b':' {
        let mut j = start + 1;
        while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b':' || bytes[j] == b'.')
        {
            j += 1;
        }
        if let Some(p) = bytes[start + 1..j].iter().rposition(|b| *b == b':') {
            pos = Some(start + 1 + p + 1);
        }
    }
    // 形式三：`[0-9.]+:`
    if pos.is_none() && (bytes[start].is_ascii_digit() || bytes[start] == b'.') {
        let mut j = start;
        while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b':' {
            pos = Some(j + 1);
        }
    }
    let digits_start = pos?;
    // `[0-9]{1,5}`：超过 5 位连续数字时整条不匹配（与 Go 正则回溯结果一致）。
    let mut digits_end = digits_start;
    while digits_end < bytes.len() && bytes[digits_end].is_ascii_digit() {
        digits_end += 1;
    }
    let count = digits_end - digits_start;
    if count == 0 || count > 5 {
        return None;
    }
    let digits = std::str::from_utf8(&bytes[digits_start..digits_end]).ok()?;
    let port: u16 = digits.parse().ok()?;
    // `(?:[^0-9]|$)`：匹配结尾字符（会被消费）或文本结尾。
    let next = if digits_end < bytes.len() {
        digits_end + 1
    } else {
        digits_end
    };
    Some((port, next))
}

/// 读取远端 TCP 监听端口集合。第二个返回值表示探测是否成功。
async fn listening_ports<R: Runner + ?Sized>(r: &R) -> (HashSet<u16>, bool) {
    for cmd in ["ss -tlnH", "netstat -tln"] {
        if let Ok(out) = run(r, &sudo_sh(cmd)).await {
            let set: HashSet<u16> = extract_ports(&out).into_iter().collect();
            return (set, true);
        }
    }
    (HashSet::new(), false)
}

/// 确保 sshd 特权分离目录存在。
///
/// `sshd -t/-T` 在服务停止后（例如套接字激活模式）会因缺少 `/run/sshd` 而直接失败。
async fn ensure_sshd_priv_sep<R: Runner + ?Sized>(r: &R) {
    let _ = run(
        r,
        &sudo_sh("mkdir -p /run/sshd && chmod 0755 /run/sshd && chown root:root /run/sshd"),
    )
    .await;
}

/// 执行 `sshd -T` 获取最终生效配置。
async fn sshd_effective<R: Runner + ?Sized>(
    r: &R,
    sshd: &str,
) -> Result<(HashMap<String, Vec<String>>, String), SecurityError> {
    let out = run(r, &sudo_sh(&format!("{sshd} -T"))).await?;
    let mut eff: HashMap<String, Vec<String>> = HashMap::new();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let key = fields[0].to_lowercase();
        eff.entry(key).or_default().push(fields[1..].join(" "));
    }
    Ok((eff, out))
}

fn eff_first<'a>(eff: &'a HashMap<String, Vec<String>>, key: &str) -> Option<&'a str> {
    eff.get(&key.to_lowercase())
        .and_then(|vals| vals.first())
        .map(|v| v.as_str())
}

fn eff_bool(eff: &HashMap<String, Vec<String>>, key: &str) -> Option<bool> {
    let v = eff_first(eff, key)?;
    match v.to_lowercase().as_str() {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

// --- 配置解析 ---

/// 解析 sshd_config，只关心 Match 之前的全局指令。
fn parse_sshd_config(text: &str) -> Vec<SshdDirective> {
    let mut dirs: Vec<SshdDirective> = Vec::new();
    let mut in_match = false;
    for (i, raw) in text.split('\n').enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let key = fields[0];
        if key.eq_ignore_ascii_case("Match") {
            in_match = true;
            continue;
        }
        dirs.push(SshdDirective {
            key: key.to_string(),
            value: fields[1..].join(" "),
            line: i,
            in_match,
        });
    }
    dirs
}

/// 返回首个全局指令的值（sshd 对多数指令采用「首次出现生效」）。
fn global_first<'a>(dirs: &'a [SshdDirective], key: &str) -> Option<&'a str> {
    dirs.iter()
        .find(|d| !d.in_match && d.key.eq_ignore_ascii_case(key))
        .map(|d| d.value.as_str())
}

/// 列出 `sshd_config.d` 下被通配符包含的文件。
async fn include_files<R: Runner + ?Sized>(r: &R) -> Vec<String> {
    let script = format!(r#"for f in {SSHD_DROPIN_DIR}/*.conf; do [ -f "$f" ] && echo "$f"; done"#);
    let out = match run(r, &format!("sh -c {}", shell_quote(&script))).await {
        Ok(out) => out,
        Err(_) => return Vec::new(),
    };
    if out.trim().is_empty() {
        return Vec::new();
    }
    out.split('\n')
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect()
}

fn config_includes_drop_in_dir(text: &str) -> bool {
    parse_sshd_config(text).iter().any(|d| {
        !d.in_match && d.key.eq_ignore_ascii_case("Include") && d.value.contains("sshd_config.d")
    })
}

// --- 状态 ---

/// 汇总 SSH 服务状态。优先用 `sshd -T` 作为生效配置来源。
pub async fn report_ssh<R: Runner + ?Sized>(r: &R) -> Result<SSHStatus, SecurityError> {
    let mut st = SSHStatus {
        config_path: SSHD_CONFIG_PATH.to_string(),
        activation: "unknown".to_string(),
        effective_from: "sshd -T".to_string(),
        ..Default::default()
    };

    let (text, exists) = read_file(r, SSHD_CONFIG_PATH).await?;
    if !exists {
        return Err(SecurityError::Other(format!("未找到 {SSHD_CONFIG_PATH}")));
    }
    let dirs = parse_sshd_config(&text);

    match sshd_binary(r).await {
        Ok(sshd) => match sshd_effective(r, &sshd).await {
            Ok((eff, _)) => {
                if let Some(vals) = eff.get("port") {
                    for v in vals {
                        if let Some(p) = scan_int_prefix(v) {
                            if p > 0 && p <= 65535 {
                                st.ports.push(p as u16);
                            }
                        }
                    }
                }
                if let Some(v) = eff_bool(&eff, "passwordauthentication") {
                    st.password_authentication = v;
                }
                if let Some(v) = eff_bool(&eff, "pubkeyauthentication") {
                    st.pubkey_authentication = v;
                }
                if let Some(v) = eff_first(&eff, "permitrootlogin") {
                    st.permit_root_login = v.to_string();
                }
            }
            Err(_) => {
                st.effective_from = "配置文件解析".to_string();
                st.warnings.push(
                    "无法执行 sshd -T（需要免密 sudo），展示值来自配置文件解析，可能被 sshd_config.d 覆盖"
                        .to_string(),
                );
                st.fill_from_config(&dirs);
            }
        },
        Err(err) => {
            st.effective_from = "配置文件解析".to_string();
            st.warnings.push(err.to_string());
            st.fill_from_config(&dirs);
        }
    }

    if st.ports.is_empty() {
        let eff_ports = config_ports(&dirs);
        if !eff_ports.is_empty() {
            st.ports = eff_ports;
        } else {
            st.ports = vec![22];
            st.warnings
                .push("配置中未显式设置 Port，按默认 22 端口展示".to_string());
        }
    }
    st.ports.sort_unstable();
    st.port = join_ports(&st.ports);

    st.includes = include_files(r).await;

    // 服务状态与激活方式。
    st.daemon_active =
        active_unit_no_sudo(r, "ssh.service").await || active_unit_no_sudo(r, "sshd.service").await;
    st.socket_active = active_unit_no_sudo(r, "ssh.socket").await;
    if st.socket_active && !st.daemon_active {
        st.activation = "systemd-socket".to_string();
        st.unit = "ssh.socket".to_string();
    } else if st.daemon_active && active_unit_no_sudo(r, "ssh.service").await {
        st.activation = "systemd".to_string();
        st.unit = "ssh.service".to_string();
    } else if st.daemon_active {
        st.activation = "systemd".to_string();
        st.unit = "sshd.service".to_string();
    } else if systemd_present(r).await {
        st.activation = "systemd".to_string();
        if active_unit(r, "sshd.service").await {
            st.activation = "systemd".to_string();
            st.unit = "sshd.service".to_string();
        } else {
            st.unit = "ssh.service".to_string();
        }
    } else if command_exists(r, "service").await {
        st.activation = "sysv".to_string();
    }

    if st.activation == "systemd-socket" {
        let p = unit_listen_ports(r, "ssh.socket").await;
        if !p.is_empty() {
            st.ports = p.clone();
            st.port = join_ports(&p);
        }
    }

    if st.password_authentication && st.effective_from == "配置文件解析" {
        st.warnings
            .push("密码登录状态未能通过 sshd -T 校验".to_string());
    }
    Ok(st)
}

fn config_ports(dirs: &[SshdDirective]) -> Vec<u16> {
    let mut seen: HashSet<u16> = HashSet::new();
    let mut ports: Vec<u16> = Vec::new();
    for d in dirs {
        if d.in_match || !d.key.eq_ignore_ascii_case("Port") {
            continue;
        }
        if let Some(p) = scan_int_prefix(d.value.trim()) {
            if p > 0 && p <= 65535 {
                let p = p as u16;
                if seen.insert(p) {
                    ports.push(p);
                }
            }
        }
    }
    ports.sort_unstable();
    ports
}

fn join_ports(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// 解析整数前缀，等价于 `fmt.Sscanf(s, "%d", &p)`：允许尾随垃圾字符。
fn scan_int_prefix(s: &str) -> Option<i64> {
    let s = s.trim_start();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut negative = false;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        negative = bytes[i] == b'-';
        i += 1;
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    let value: i64 = s[start..i].parse().ok()?;
    Some(if negative { -value } else { value })
}

// --- 配置改写 ---

/// 取行首缩进（空格与制表符）。
fn leading_indent(raw: &str) -> &str {
    let trimmed = raw.trim_start_matches([' ', '\t']);
    &raw[..raw.len() - trimmed.len()]
}

/// 将首个全局 Port 改为新端口，并注释后续重复项。
/// 返回是否修改成功。
fn apply_port_to_config(text: &str, port: u16) -> (String, bool) {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut in_match = false;
    let mut replaced = false;
    let mut match_line: isize = -1;
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 1);

    for raw in lines {
        let trimmed = raw.trim();
        let lower = trimmed.to_lowercase();
        if match_line < 0 && lower.starts_with("match ") {
            match_line = out.len() as isize;
        }
        if lower.starts_with("match ") {
            in_match = true;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if !in_match && !fields.is_empty() && fields[0].eq_ignore_ascii_case("Port") {
            if !replaced {
                out.push(format!("{}Port {port}", leading_indent(raw)));
                replaced = true;
            } else {
                out.push(format!("# GuardShell: 已注释重复的 Port 指令 -> {trimmed}"));
            }
            continue;
        }
        out.push(raw.to_string());
    }

    if !replaced {
        let insert = format!("Port {port}");
        if match_line >= 0 {
            let tail = out.split_off(match_line as usize);
            out.push(insert);
            out.push(String::new());
            out.extend(tail);
        } else if out.last().is_some_and(|l| l.trim().is_empty()) {
            // 追加到文件末尾，避免破坏开头的注释头。
            let last = out.len() - 1;
            out[last] = insert;
            out.push(String::new());
        } else {
            out.push(insert);
            out.push(String::new());
        }
    }
    (out.join("\n"), true)
}

/// 改写首个全局指令，并注释后续重复项；不存在时插入到首个 Match 之前。
fn apply_directive_to_config(text: &str, key: &str, value: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut in_match = false;
    let mut replaced = false;
    let mut match_line: isize = -1;
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 1);

    for raw in lines {
        let trimmed = raw.trim();
        let lower = trimmed.to_lowercase();
        if match_line < 0 && lower.starts_with("match ") {
            match_line = out.len() as isize;
        }
        if lower.starts_with("match ") {
            in_match = true;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if !in_match && !fields.is_empty() && fields[0].eq_ignore_ascii_case(key) {
            if !replaced {
                out.push(format!("{}{key} {value}", leading_indent(raw)));
                replaced = true;
            } else {
                out.push(format!("# GuardShell: 重复的 {key} 已注释 -> {trimmed}"));
            }
            continue;
        }
        out.push(raw.to_string());
    }

    if !replaced {
        let insert = format!("{key} {value}");
        if match_line >= 0 {
            let tail = out.split_off(match_line as usize);
            out.push(insert);
            out.extend(tail);
        } else {
            out.push(insert);
        }
    }
    out.join("\n")
}

// --- 服务控制 ---

async fn service_candidates<R: Runner + ?Sized>(r: &R) -> Vec<String> {
    if systemd_present(r).await {
        if active_unit_no_sudo(r, "ssh.service").await || active_unit(r, "ssh.service").await {
            return vec!["ssh.service".to_string(), "sshd.service".to_string()];
        }
        if active_unit_no_sudo(r, "sshd.service").await || active_unit(r, "sshd.service").await {
            return vec!["sshd.service".to_string(), "ssh.service".to_string()];
        }
        return vec!["ssh.service".to_string(), "sshd.service".to_string()];
    }
    Vec::new()
}

/// 依次尝试 sshd / ssh，兼容不同发行版的单元名。
async fn restart_sshd_service<R: Runner + ?Sized>(r: &R) -> Result<String, SecurityError> {
    // systemd 套接字激活（Ubuntu 24.04 等默认）：ssh.service 由 ssh.socket 拉起，
    // 手工 restart ssh.service 不会重新获得监听 FD，会与 socket 抢端口。
    // 正确做法是停止服务、重启 socket，由下一次连接重新激活并读取最新配置。
    if systemd_present(r).await && active_unit_no_sudo(r, "ssh.socket").await {
        let _ = run(r, &sudo_sh("systemctl stop ssh.service")).await;
        run(r, &sudo_sh("systemctl restart ssh.socket")).await?;
        return Ok("ssh.socket".to_string());
    }
    let mut last_err: Option<SecurityError> = None;
    if systemd_present(r).await {
        for unit in service_candidates(r).await {
            match run(r, &sudo_sh(&format!("systemctl restart {unit}"))).await {
                Ok(_) => return Ok(unit),
                Err(err) => last_err = Some(err),
            }
        }
    }
    for name in ["ssh", "sshd"] {
        if command_exists(r, "service").await {
            match run(r, &sudo_sh(&format!("service {name} restart"))).await {
                Ok(_) => return Ok(name.to_string()),
                Err(err) => last_err = Some(err),
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        SecurityError::Other("未找到可用的 sshd 服务管理方式（systemd / service）".into())
    }))
}

async fn reload_sshd_service<R: Runner + ?Sized>(r: &R) -> Result<String, SecurityError> {
    if systemd_present(r).await {
        for unit in service_candidates(r).await {
            if run(r, &sudo_sh(&format!("systemctl reload {unit}")))
                .await
                .is_ok()
            {
                return Ok(unit);
            }
        }
    }
    restart_sshd_service(r).await
}

/// 重启 SSH 服务并校验进程状态。
pub async fn restart_sshd<R: Runner + ?Sized>(r: &R) -> Result<OpResult, SecurityError> {
    let mut res = OpResult::new("SSH 服务已重启");
    let unit = restart_sshd_service(r)
        .await
        .map_err(|err| SecurityError::Other(format!("重启 SSH 服务失败: {err}")))?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    if !unit.is_empty() {
        res.add_step(format!("已重启服务单元 {unit}"));
    }
    if !active_unit_no_sudo(r, "ssh.service").await
        && !active_unit_no_sudo(r, "sshd.service").await
        && !unit.is_empty()
    {
        res.add_warning(format!(
            "服务重启后未检测到 active 状态，请检查 systemctl status {unit}"
        ));
    }
    Ok(res)
}

// --- 端口变更 ---

/// 修改 SSH 端口，包含备份、语法校验、重启与失败回滚。
/// 兼容 Ubuntu 24.04 的 ssh.socket 套接字激活模式。
pub async fn change_ssh_port<R: Runner + ?Sized>(
    r: &R,
    port: u16,
) -> Result<OpResult, SecurityError> {
    validate_port(port).map_err(SecurityError::Other)?;
    ensure_sshd_priv_sep(r).await;
    let mut res = OpResult::new(format!("SSH 端口已切换为 {port}"));

    let (text, exists) = read_file(r, SSHD_CONFIG_PATH).await?;
    if !exists {
        return Err(SecurityError::Other(format!("未找到 {SSHD_CONFIG_PATH}")));
    }
    let sshd = sshd_binary(r).await?;

    // 端口冲突检测：与当前 SSH 端口相同时按幂等处理；被其他进程监听则直接拒绝。
    if let Ok((eff, _)) = sshd_effective(r, &sshd).await {
        if let Some(vals) = eff.get("port") {
            for v in vals {
                if v.trim() == port.to_string() {
                    return Ok(OpResult::new(format!("SSH 端口已经是 {port}，无需修改")));
                }
            }
        }
    }
    let (ports, known) = listening_ports(r).await;
    if known && ports.contains(&port) {
        return Err(SecurityError::Other(format!(
            "端口 {port} 已被占用（ss/netstat 检测到监听），请换一个端口"
        )));
    }

    let backup = backup_file(r, SSHD_CONFIG_PATH)
        .await
        .map_err(|err| SecurityError::Other(format!("修改端口前备份失败，已中止: {err}")))?;
    res.backup = backup.clone();
    res.add_step(format!("已备份配置到 {backup}"));

    let (new_text, _) = apply_port_to_config(&text, port);
    write_file_root(r, SSHD_CONFIG_PATH, &new_text).await?;
    res.add_step(format!("已写入 Port {port}"));

    if let Err(err) = run(r, &sudo_sh(&format!("{sshd} -t"))).await {
        let out = err.output().to_string();
        let _ = restore_file(r, &backup, SSHD_CONFIG_PATH).await;
        return Err(SecurityError::Other(format!(
            "sshd 配置语法校验失败，已自动回滚: {err}; 输出: {out}"
        )));
    }
    res.add_step("sshd -t 语法校验通过");

    // 尽力自动在现有防火墙上放行新端口，避免重启后把自己挡在门外。
    match super::firewall::open_firewall_port(r, port).await {
        Err(ferr) => res.add_warning(format!(
            "未能自动在防火墙放行 {port}/tcp：{ferr}；若远端启用了防火墙，请先手动放行再断开当前会话"
        )),
        Ok(fw) => {
            res.add_step(fw.message.clone());
            for step in &fw.steps {
                res.add_step(step.clone());
            }
            for w in &fw.warnings {
                res.add_warning(w.clone());
            }
        }
    }

    // 检查是否还有其他 Port 来源（Include 文件）。
    for d in parse_sshd_config(&text) {
        if d.key.eq_ignore_ascii_case("Include") && !d.in_match {
            res.add_warning(format!(
                "检测到 Include 指令（{}），请确认其中没有额外的 Port 覆盖",
                d.value
            ));
        }
    }

    let socket_mode = active_unit_no_sudo(r, "ssh.socket").await;
    if socket_mode {
        res.add_step("检测到 ssh.socket 套接字激活模式，写入 socket 监听覆盖配置");
        let drop_in = format!("[Socket]\nListenStream=\nListenStream={port}\n");
        if let Err(err) = run(r, &sudo_sh("mkdir -p /etc/systemd/system/ssh.socket.d")).await {
            let _ = restore_file(r, &backup, SSHD_CONFIG_PATH).await;
            return Err(SecurityError::Other(format!(
                "创建 ssh.socket 覆盖目录失败: {err}"
            )));
        }
        if let Err(err) = write_file_root(r, SSH_SOCKET_DROPIN, &drop_in).await {
            let _ = restore_file(r, &backup, SSHD_CONFIG_PATH).await;
            return Err(err);
        }
        if let Err(err) = run(r, &sudo_sh("systemctl daemon-reload")).await {
            let _ = remove_file_root(r, SSH_SOCKET_DROPIN).await;
            let _ = restore_file(r, &backup, SSHD_CONFIG_PATH).await;
            return Err(SecurityError::Other(format!(
                "systemctl daemon-reload 失败: {err}"
            )));
        }
        if let Err(err) = restart_sshd_service(r).await {
            let _ = remove_file_root(r, SSH_SOCKET_DROPIN).await;
            let _ = run(r, &sudo_sh("systemctl daemon-reload")).await;
            let _ = run(r, &sudo_sh("systemctl restart ssh.socket")).await;
            let _ = restore_file(r, &backup, SSHD_CONFIG_PATH).await;
            return Err(SecurityError::Other(format!(
                "重启 ssh.socket 失败，已回滚: {err}"
            )));
        }
        res.add_step(format!("ssh.socket 已重启，新监听端口 {port}"));
    } else {
        if let Err(err) = restart_sshd_service(r).await {
            let _ = restore_file(r, &backup, SSHD_CONFIG_PATH).await;
            let _ = restart_sshd_service(r).await;
            return Err(SecurityError::Other(format!(
                "重启 SSH 服务失败，已回滚: {err}"
            )));
        }
        res.add_step("SSH 服务已重启");
    }

    // 校验新端口是否真的在监听；失败则完整回滚。
    let mut ok = false;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (ports, known) = listening_ports(r).await;
        if known {
            ok = ports.contains(&port);
            if ok {
                break;
            }
            continue;
        }
        // 无法读取监听状态时，用 sshd -T 作为退路。
        if let Ok((eff, _)) = sshd_effective(r, &sshd).await {
            if let Some(vals) = eff.get("port") {
                for v in vals {
                    if let Some(p) = scan_int_prefix(v.trim()) {
                        if p == port as i64 {
                            ok = true;
                        }
                    }
                }
            }
            break;
        }
    }

    if !ok {
        let _ = restore_file(r, &backup, SSHD_CONFIG_PATH).await;
        if socket_mode {
            let _ = remove_file_root(r, SSH_SOCKET_DROPIN).await;
            let _ = run(r, &sudo_sh("systemctl daemon-reload")).await;
            let _ = run(r, &sudo_sh("systemctl restart ssh.socket")).await;
        } else {
            let _ = restart_sshd_service(r).await;
        }
        return Err(SecurityError::Other(format!(
            "新端口 {port} 未处于监听状态，已自动回滚到原配置（备份: {backup}）"
        )));
    }

    res.add_step(format!("已确认端口 {port} 处于监听状态"));
    if socket_mode {
        res.add_warning(format!(
            "套接字激活模式下现有连接通常保持，但新连接必须使用端口 {port}"
        ));
    } else {
        res.add_warning(format!("当前会话不会被断开，但新连接必须使用端口 {port}"));
    }
    res.add_warning("建议保留当前终端，另开一个终端验证新端口可登录后再关闭旧会话");
    Ok(res)
}

// --- 认证方式切换 ---

async fn has_authorized_keys<R: Runner + ?Sized>(r: &R) -> bool {
    let cmd =
        r#"sh -c 'test -s "$HOME/.ssh/authorized_keys" || test -s "$HOME/.ssh/authorized_keys2"'"#;
    r.run(cmd).await.is_ok()
}

fn auth_drop_in_content(password: bool, pubkey: bool) -> String {
    format!(
        "# 由 GuardShell 管理，请勿手工修改\nPasswordAuthentication {}\nPubkeyAuthentication {}\n",
        yes_no(password),
        yes_no(pubkey)
    )
}

fn yes_no(v: bool) -> &'static str {
    if v {
        "yes"
    } else {
        "no"
    }
}

/// 统一处理认证方式变更，包含互锁保护、校验与回滚。
async fn set_auth<R: Runner + ?Sized>(
    r: &R,
    key: &str,
    enable: bool,
    force: bool,
) -> Result<OpResult, SecurityError> {
    ensure_sshd_priv_sep(r).await;
    let st = report_ssh(r).await?;

    if key.eq_ignore_ascii_case("PasswordAuthentication") && !enable && !force {
        if !st.pubkey_authentication {
            return Err(SecurityError::Other(
                "拒绝关闭密码登录：PubkeyAuthentication 当前为 no，关闭后将无法登录。如确认要继续，请使用强制模式"
                    .into(),
            ));
        }
        if !has_authorized_keys(r).await {
            return Err(SecurityError::Other(
                "拒绝关闭密码登录：当前用户没有可用的 ~/.ssh/authorized_keys，关闭后将无法登录。如确认要继续，请使用强制模式"
                    .into(),
            ));
        }
    }
    if key.eq_ignore_ascii_case("PubkeyAuthentication")
        && !enable
        && !force
        && !st.password_authentication
    {
        return Err(SecurityError::Other(
            "拒绝关闭公钥登录：PasswordAuthentication 当前为 no，关闭后将无法登录。如确认要继续，请使用强制模式"
                .into(),
        ));
    }

    let (text, exists) = read_file(r, SSHD_CONFIG_PATH).await?;
    if !exists {
        return Err(SecurityError::Other(format!("未找到 {SSHD_CONFIG_PATH}")));
    }
    let sshd = sshd_binary(r).await?;

    let mut new_password = st.password_authentication;
    let mut new_pubkey = st.pubkey_authentication;
    if key.eq_ignore_ascii_case("PasswordAuthentication") {
        new_password = enable;
    } else {
        new_pubkey = enable;
    }

    let mode = if enable { "启用" } else { "关闭" };
    let mut res = OpResult::new(format!("已{mode} {key}"));

    let backup = backup_file(r, SSHD_CONFIG_PATH)
        .await
        .map_err(|err| SecurityError::Other(format!("修改认证方式前备份失败，已中止: {err}")))?;
    res.backup = backup.clone();
    res.add_step(format!("已备份配置到 {backup}"));

    // 主配置与 drop-in 同时写入，确保在两种 Include 拓扑下都生效（sshd 多数指令「首次出现生效」）。
    let mut new_text =
        apply_directive_to_config(&text, "PasswordAuthentication", yes_no(new_password));
    new_text = apply_directive_to_config(&new_text, "PubkeyAuthentication", yes_no(new_pubkey));
    write_file_root(r, SSHD_CONFIG_PATH, &new_text).await?;

    let mut drop_in_written = false;
    if config_includes_drop_in_dir(&text) {
        if let Err(err) = write_file_root(
            r,
            GUARDSHELL_DROPIN,
            &auth_drop_in_content(new_password, new_pubkey),
        )
        .await
        {
            let _ = restore_file(r, &backup, SSHD_CONFIG_PATH).await;
            return Err(err);
        }
        drop_in_written = true;
        res.add_step(format!("已写入 {GUARDSHELL_DROPIN}"));
    } else {
        res.add_warning(format!(
            "主配置未 Include sshd_config.d，已仅修改 {SSHD_CONFIG_PATH}"
        ));
    }
    res.add_step(format!("已写入 {key} 配置"));

    if let Err(err) = run(r, &sudo_sh(&format!("{sshd} -t"))).await {
        let out = err.output().to_string();
        let _ = restore_file(r, &backup, SSHD_CONFIG_PATH).await;
        if drop_in_written {
            let _ = remove_file_root(r, GUARDSHELL_DROPIN).await;
        }
        return Err(SecurityError::Other(format!(
            "sshd 配置语法校验失败，已自动回滚: {err}; 输出: {out}"
        )));
    }
    res.add_step("sshd -t 语法校验通过");

    if let Err(err) = reload_sshd_service(r).await {
        let _ = restore_file(r, &backup, SSHD_CONFIG_PATH).await;
        if drop_in_written {
            let _ = remove_file_root(r, GUARDSHELL_DROPIN).await;
        }
        let _ = restart_sshd_service(r).await;
        return Err(SecurityError::Other(format!(
            "重载 SSH 服务失败，已自动回滚: {err}"
        )));
    }
    res.add_step("SSH 服务已重载配置");

    // 用 sshd -T 验证最终生效值，避免 drop-in 覆盖导致「以为改了其实没改」。
    match sshd_effective(r, &sshd).await {
        Ok((eff, _)) => {
            let got = eff_bool(&eff, key);
            if got != Some(enable) {
                let _ = restore_file(r, &backup, SSHD_CONFIG_PATH).await;
                if drop_in_written {
                    let _ = remove_file_root(r, GUARDSHELL_DROPIN).await;
                }
                let _ = reload_sshd_service(r).await;
                let actual = eff
                    .get(&key.to_lowercase())
                    .map(|vals| vals.join(" "))
                    .unwrap_or_default();
                return Err(SecurityError::Other(format!(
                    "配置未生效：期望 {key} {}，实际为 {:?}；已回滚。请检查 sshd_config.d 中的其他覆盖文件",
                    yes_no(enable),
                    actual
                )));
            }
            res.add_step(format!("sshd -T 验证生效：{key} {}", yes_no(enable)));
        }
        Err(eff_err) => res.add_warning(format!("无法通过 sshd -T 复核生效值：{eff_err}")),
    }

    if key.eq_ignore_ascii_case("PasswordAuthentication") && !enable {
        res.add_warning("密码登录已关闭，请保持当前会话并立即用密钥新开一个会话验证");
    }
    Ok(res)
}

/// 开启或关闭密码登录。
pub async fn set_password_auth<R: Runner + ?Sized>(
    r: &R,
    enable: bool,
    force: bool,
) -> Result<OpResult, SecurityError> {
    set_auth(r, "PasswordAuthentication", enable, force).await
}

/// 开启或关闭公钥登录。
pub async fn set_pubkey_auth<R: Runner + ?Sized>(
    r: &R,
    enable: bool,
    force: bool,
) -> Result<OpResult, SecurityError> {
    set_auth(r, "PubkeyAuthentication", enable, force).await
}

/// 切换密码登录状态。
pub async fn toggle_password_auth<R: Runner + ?Sized>(r: &R) -> Result<OpResult, SecurityError> {
    let st = report_ssh(r).await?;
    set_password_auth(r, !st.password_authentication, true).await
}

/// 切换公钥登录状态。
pub async fn toggle_pubkey_auth<R: Runner + ?Sized>(r: &R) -> Result<OpResult, SecurityError> {
    let st = report_ssh(r).await?;
    set_pubkey_auth(r, !st.pubkey_authentication, true).await
}

/// 备份路径形如 `/etc/ssh/sshd_config.guardshell-YYYYmmdd-HHMMSS.bak`。
fn is_sshd_backup_path(path: &str) -> bool {
    const PREFIX: &str = "/etc/ssh/sshd_config.guardshell-";
    let Some(rest) = path.strip_prefix(PREFIX) else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(".bak") else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() == 15
        && bytes[8] == b'-'
        && bytes[..8].iter().all(|c| c.is_ascii_digit())
        && bytes[9..].iter().all(|c| c.is_ascii_digit())
}

/// 从备份恢复 sshd_config，并做语法校验与重载，失败自动回滚。
pub async fn restore_sshd_backup<R: Runner + ?Sized>(
    r: &R,
    backup: &str,
) -> Result<OpResult, SecurityError> {
    if !is_sshd_backup_path(backup) {
        return Err(SecurityError::Other(format!("非法的备份路径: {backup:?}")));
    }
    let sshd = sshd_binary(r).await?;
    match read_file(r, backup).await {
        Ok((_, true)) => {}
        Ok((_, false)) => {
            return Err(SecurityError::Other(format!("备份文件不存在: {backup}")));
        }
        Err(err) => return Err(err),
    }

    let mut res = OpResult::new("已从备份恢复 SSH 配置");
    // 恢复前再备份一次当前配置，保证恢复动作本身可回滚。
    let pre_backup = backup_file(r, SSHD_CONFIG_PATH)
        .await
        .map_err(|err| SecurityError::Other(format!("恢复前备份当前配置失败: {err}")))?;
    res.backup = pre_backup.clone();
    res.add_step(format!("已备份当前配置到 {pre_backup}"));

    restore_file(r, backup, SSHD_CONFIG_PATH).await?;
    res.add_step(format!("已用 {backup} 覆盖 {SSHD_CONFIG_PATH}"));

    if let Err(err) = run(r, &sudo_sh(&format!("{sshd} -t"))).await {
        let out = err.output().to_string();
        let _ = restore_file(r, &pre_backup, SSHD_CONFIG_PATH).await;
        return Err(SecurityError::Other(format!(
            "备份配置语法校验失败，已回滚到恢复前状态: {err}; 输出: {out}"
        )));
    }
    res.add_step("sshd -t 语法校验通过");

    if let Err(err) = reload_sshd_service(r).await {
        let _ = restore_file(r, &pre_backup, SSHD_CONFIG_PATH).await;
        let _ = reload_sshd_service(r).await;
        return Err(SecurityError::Other(format!(
            "重载 SSH 服务失败，已回滚: {err}"
        )));
    }
    res.add_step("SSH 服务已重载");
    res.add_warning("恢复的配置可能改变端口或认证方式，请保持当前会话并另开终端验证");
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::ExecError;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    /// 队列式假 Runner：按顺序返回预置结果，并记录收到的每条命令。
    struct FakeRunner {
        queue: Mutex<VecDeque<Result<String, ExecError>>>,
        commands: Mutex<Vec<String>>,
    }

    impl FakeRunner {
        fn new() -> Self {
            Self {
                queue: Mutex::new(VecDeque::new()),
                commands: Mutex::new(Vec::new()),
            }
        }

        fn push_ok(&self, out: &str) {
            self.queue
                .lock()
                .expect("queue lock")
                .push_back(Ok(out.to_string()));
        }

        fn push_err(&self, out: &str, status: u32) {
            self.queue
                .lock()
                .expect("queue lock")
                .push_back(Err(ExecError::Command {
                    output: out.to_string(),
                    status,
                }));
        }

        fn commands(&self) -> Vec<String> {
            self.commands.lock().expect("commands lock").clone()
        }

        fn pending(&self) -> usize {
            self.queue.lock().expect("queue lock").len()
        }
    }

    impl Runner for FakeRunner {
        fn run<'a>(
            &'a self,
            command: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<String, ExecError>> + Send + 'a>> {
            self.commands
                .lock()
                .expect("commands lock")
                .push(command.to_string());
            let result = self
                .queue
                .lock()
                .expect("queue lock")
                .pop_front()
                .unwrap_or_else(|| {
                    Err(ExecError::Transport(format!(
                        "unexpected command: {command}"
                    )))
                });
            Box::pin(async move { result })
        }
    }

    /// `report_ssh` 的完整命令序列（`sshd -T` 可用、无 systemd、无 service）。
    fn queue_report_ssh_ok(fake: &FakeRunner, config: &str, effective: &str) {
        fake.push_ok(config); // cat /etc/ssh/sshd_config
        fake.push_ok(""); // test -x /usr/sbin/sshd
        fake.push_ok(effective); // sudo -n sh -c '/usr/sbin/sshd -T'
        fake.push_ok(""); // 遍历 sshd_config.d
        fake.push_err("", 1); // command -v systemctl（ssh.service）
        fake.push_err("", 1); // command -v systemctl（sshd.service）
        fake.push_err("", 1); // command -v systemctl（ssh.socket）
        fake.push_err("", 1); // systemdPresent（switch）
        fake.push_err("", 1); // command -v service
    }

    const CONFIG: &str = "# 注释\nPort 22\nPasswordAuthentication yes\n";
    const EFFECTIVE: &str =
        "port 22\npasswordauthentication no\npubkeyauthentication yes\npermitrootlogin prohibit-password\n";

    #[test]
    fn extract_ports_matches_go() {
        let text = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n\
                    LISTEN 0 128 [::]:2222 [::]:*\n\
                    LISTEN 0 128 127.0.0.1:631 0.0.0.0:*\n\
                    LISTEN 0 128 [::1]:2222 [::]:*\n";
        assert_eq!(extract_ports(text), vec![22, 631, 2222]);

        // 超过 5 位数字不匹配；0 端口被忽略。
        assert_eq!(extract_ports("0.0.0.0:123456"), Vec::<u16>::new());
        assert!(extract_ports("0.0.0.0:0").is_empty());
    }

    #[test]
    fn parses_sshd_config() {
        let text = "# 注释\nPort 22\nPasswordAuthentication yes\nMatch User git\n    PasswordAuthentication no\n    AllowTcpForwarding yes\n";
        let dirs = parse_sshd_config(text);
        assert_eq!(dirs.len(), 4);
        assert_eq!(global_first(&dirs, "port"), Some("22"));
        assert_eq!(global_first(&dirs, "PasswordAuthentication"), Some("yes"));
        assert!(dirs[2].in_match);
        assert_eq!(dirs[2].value, "no");
    }

    #[test]
    fn applies_port_to_config() {
        let cases: Vec<(&str, &str, Vec<&str>)> = vec![
            (
                "替换现有端口",
                "Port 22\nPasswordAuthentication yes\n",
                vec!["Port 2222", "PasswordAuthentication yes"],
            ),
            (
                "注释重复端口",
                "Port 22\nPort 22\n",
                vec![
                    "Port 2222",
                    "# GuardShell: 已注释重复的 Port 指令 -> Port 22",
                ],
            ),
            ("缺失时追加", "# 仅注释\n", vec!["# 仅注释", "Port 2222"]),
            (
                "Match 块内端口不动",
                "Port 22\nMatch User git\nPort 3333\n",
                vec!["Port 2222", "Match User git", "Port 3333"],
            ),
        ];
        for (name, input, want) in cases {
            let (got, changed) = apply_port_to_config(input, 2222);
            assert!(changed, "{name}: 应报告已修改");
            let lines: Vec<&str> = got.trim().split('\n').collect();
            assert_eq!(lines.len(), want.len(), "{name}: 结果 = {got:?}");
            for (i, w) in want.iter().enumerate() {
                assert_eq!(lines[i].trim(), *w, "{name}: 第 {i} 行（完整 {got:?}）");
            }
        }
    }

    #[test]
    fn applies_directive_and_is_idempotent() {
        let out = apply_directive_to_config(
            "PasswordAuthentication yes\nPasswordAuthentication yes\n",
            "PasswordAuthentication",
            "no",
        );
        assert!(out.starts_with("PasswordAuthentication no"));
        assert!(!out.contains("\nPasswordAuthentication yes"));
        assert!(out.contains("已注释"));

        // 不存在时插入到 Match 之前。
        let out = apply_directive_to_config(
            "Match User git\nX11Forwarding yes\n",
            "PubkeyAuthentication",
            "no",
        );
        let idx_match = out.find("Match User git").expect("含 Match");
        let idx_new = out.find("PubkeyAuthentication no").expect("含新指令");
        assert!(idx_new < idx_match, "{out:?}");

        // 重复应用结果稳定。
        let once = apply_directive_to_config("PermitRootLogin yes\n", "PermitRootLogin", "no");
        let twice = apply_directive_to_config(&once, "PermitRootLogin", "no");
        assert_eq!(once, twice);
    }

    #[test]
    fn eff_accessors_work() {
        let mut eff: HashMap<String, Vec<String>> = HashMap::new();
        eff.insert("passwordauthentication".into(), vec!["no".into()]);
        eff.insert("permitrootlogin".into(), vec!["prohibit-password".into()]);
        assert_eq!(eff_first(&eff, "PasswordAuthentication"), Some("no"));
        assert_eq!(eff_bool(&eff, "PasswordAuthentication"), Some(false));
        assert_eq!(eff_bool(&eff, "x11forwarding"), None);
    }

    #[tokio::test]
    async fn report_ssh_prefers_effective_config() {
        let fake = FakeRunner::new();
        queue_report_ssh_ok(&fake, CONFIG, EFFECTIVE);
        let st = report_ssh(&fake).await.expect("report_ssh");

        assert_eq!(st.ports, vec![22]);
        assert_eq!(st.port, "22");
        assert!(!st.daemon_active);
        assert!(!st.socket_active);
        assert_eq!(st.activation, "unknown");
        assert_eq!(st.effective_from, "sshd -T");
        assert!(!st.password_authentication);
        assert!(st.pubkey_authentication);
        assert_eq!(st.permit_root_login, "prohibit-password");
        assert!(st.warnings.is_empty());
        assert_eq!(fake.pending(), 0, "命令序列应与预期完全一致");
        assert_eq!(fake.commands()[0], "cat '/etc/ssh/sshd_config' 2>&1");
    }

    #[tokio::test]
    async fn set_password_auth_refuses_when_pubkey_disabled() {
        let fake = FakeRunner::new();
        fake.push_ok(""); // ensure_sshd_priv_sep
        queue_report_ssh_ok(&fake, CONFIG, EFFECTIVE); // pubkeyauthentication yes
                                                       // ReportSSH 正常，但把 PubkeyAuthentication 置为 no 以触发互锁。
        let fake = {
            let f = FakeRunner::new();
            f.push_ok(""); // ensure_sshd_priv_sep
            queue_report_ssh_ok(
                &f,
                CONFIG,
                "port 22\npasswordauthentication yes\npubkeyauthentication no\npermitrootlogin prohibit-password\n",
            );
            f
        };
        let err = set_password_auth(&fake, false, false)
            .await
            .expect_err("应拒绝关闭密码登录");
        let msg = err.to_string();
        assert!(
            msg.contains("拒绝关闭密码登录：PubkeyAuthentication 当前为 no"),
            "{msg}"
        );
        assert_eq!(fake.pending(), 0);
        // 必须在写入任何文件之前拒绝。
        assert!(
            !fake.commands().iter().any(|c| c.contains("base64")),
            "拒绝时不应写文件: {:?}",
            fake.commands()
        );
    }

    #[tokio::test]
    async fn restore_rejects_illegal_backup_path() {
        let fake = FakeRunner::new();
        let err = restore_sshd_backup(&fake, "/etc/ssh/sshd_config.bak")
            .await
            .expect_err("非法备份路径应报错");
        assert!(err.to_string().contains("非法的备份路径"));
        assert!(fake.commands().is_empty());

        assert!(is_sshd_backup_path(
            "/etc/ssh/sshd_config.guardshell-20240102-030405.bak"
        ));
        assert!(!is_sshd_backup_path(
            "/etc/ssh/sshd_config.guardshell-2024-01-02.bak"
        ));
    }

    #[test]
    fn auth_drop_in_content_matches_go() {
        assert_eq!(
            auth_drop_in_content(true, false),
            "# 由 GuardShell 管理，请勿手工修改\nPasswordAuthentication yes\nPubkeyAuthentication no\n"
        );
    }

    #[tokio::test]
    async fn change_port_validates_port() {
        let fake = FakeRunner::new();
        let err = change_ssh_port(&fake, 0).await.expect_err("端口 0 应报错");
        assert!(err.to_string().contains("端口必须在 1-65535 之间"));
        assert!(fake.commands().is_empty());
    }
}
