//! 远端主机基础信息采集与命令控制台。

use super::runner::{shell_quote, CommandError, Runner, SecurityError};

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostInfo {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub uptime: String,
    pub user: String,
    pub home: String,
    pub is_root: bool,
    pub sudo_ok: bool,
    pub sudo_reason: String,
    pub ssh_client: String,
    pub arch: String,
}

pub async fn collect_info<R: Runner + ?Sized>(r: &R) -> Result<HostInfo, SecurityError> {
    let script = r#"echo "HOSTNAME=$(hostname 2>/dev/null)"
echo "OS=$(. /etc/os-release 2>/dev/null && printf '%s' "$PRETTY_NAME")"
echo "KERNEL=$(uname -r 2>/dev/null)"
echo "ARCH=$(uname -m 2>/dev/null)"
echo "UPTIME=$(uptime -p 2>/dev/null || uptime 2>/dev/null)"
echo "USER=$(id -un 2>/dev/null)"
echo "HOME=$HOME"
echo "UID=$(id -u 2>/dev/null)"
echo "SSHCLIENT=${SSH_CONNECTION%% *}"
if sudo -n true >/dev/null 2>&1; then echo "SUDO=ok"; else echo "SUDO=fail"; fi"#;

    let out = r
        .run(&format!("sh -c {}", shell_quote(script)))
        .await
        .map_err(|err| {
            SecurityError::Command(
                CommandError::new(
                    "采集主机信息",
                    err.output().trim().to_string(),
                    err.to_string(),
                )
                .with_status(err.status().map(|s| s as i32)),
            )
        })?;

    let mut info = HostInfo::default();
    for line in out.lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        match key {
            "HOSTNAME" => info.hostname = val.to_string(),
            "OS" => info.os = val.to_string(),
            "KERNEL" => info.kernel = val.to_string(),
            "ARCH" => info.arch = val.to_string(),
            "UPTIME" => info.uptime = val.to_string(),
            "USER" => info.user = val.to_string(),
            "HOME" => info.home = val.to_string(),
            "UID" => info.is_root = val.trim() == "0",
            "SSHCLIENT" => info.ssh_client = val.to_string(),
            "SUDO" => info.sudo_ok = val.trim() == "ok",
            _ => {}
        }
    }
    if !info.sudo_ok {
        info.sudo_reason =
            "远端 sudo 需要密码或不可用：GuardShell 依赖免密 sudo（NOPASSWD）执行系统管理操作"
                .to_string();
    }
    Ok(info)
}

/// 命令控制台：以登录用户身份执行一条命令。
pub async fn run_command<R: Runner + ?Sized>(r: &R, cmd: &str) -> Result<String, SecurityError> {
    let cmd = cmd.trim();
    if cmd.is_empty() {
        return Err(SecurityError::Other("命令不能为空".into()));
    }
    if cmd.len() > 4096 {
        return Err(SecurityError::Other("命令过长（最多 4096 字符）".into()));
    }
    match r.run(cmd).await {
        Ok(out) => Ok(out),
        Err(err) => {
            if matches!(err, crate::ssh::ExecError::Timeout(_)) {
                return Err(SecurityError::Other(err.to_string()));
            }
            Err(SecurityError::Command(
                CommandError::new(
                    cmd,
                    err.output().trim_end_matches('\n').to_string(),
                    err.to_string(),
                )
                .with_status(err.status().map(|s| s as i32)),
            ))
        }
    }
}
