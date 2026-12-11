//! fail2ban 状态采集、封禁管理与 INI 持久化。
//!
//! 本文件是 Go `internal/security/fail2ban.go` 的逐行为移植：
//! - 状态来自 `fail2ban-client status`，解析其树形输出；
//! - 封禁/解封是运行态操作，参数调整与白名单走 `/etc/fail2ban/jail.d/guardshell.local`；
//! - INI 合并保留注释与其他节，节不存在时追加到文件末尾；
//! - 先写持久化配置再 reload，reload 失败整体回滚。

use std::collections::{BTreeMap, HashSet};

use super::runner::{
    backup_file, command_exists, read_file, remove_file_root, restore_file, run, shell_quote,
    write_file_root, OpResult, Runner, SecurityError,
};
use super::sshd::{active_unit_no_sudo, systemd_present};
use super::validate::{parse_target, validate_fail2ban_value, validate_jail};

const FAIL2BAN_PERSIST_FILE: &str = "/etc/fail2ban/jail.d/guardshell.local";
const FAIL2BAN_CLIENT_BIN: &str = "fail2ban-client";
const DOCKER_ACTION_FILE: &str = "/etc/fail2ban/jail.d/guardshell-docker.local";

/// 提示容器环境里 fail2ban 可能看不到宿主机日志。
pub const DOCKER_JAILS_HINT: &str =
    "若远端为容器环境，fail2ban 需要额外配置 logpath / backend，否则看不到 sshd 日志";

const FAIL2BAN_PARAMS: [&str; 3] = ["maxretry", "bantime", "findtime"];

/// 单个 fail2ban jail 的运行状态。
#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JailStatus {
    pub jail: String,
    pub currently_failed: i64,
    pub total_failed: i64,
    pub currently_banned: i64,
    pub total_banned: i64,
    pub banned_ips: Vec<String>,
    pub params: BTreeMap<String, String>,
}

/// fail2ban 总体状态。
#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Fail2banStatus {
    pub installed: bool,
    pub running: bool,
    pub version: String,
    pub service_unit: String,
    pub jails: Vec<JailStatus>,
    pub whitelist: Vec<String>,
    pub whitelist_in: String,
    pub warnings: Vec<String>,
    /// 是否检测到 Docker 转发环境（用于提供 DOCKER-USER 修复入口）。
    pub docker: bool,
    /// Docker 封禁动作是否已经切换到 DOCKER-USER 链。
    pub docker_fixed: bool,
}

/// 返回 fail2ban 版本号。
pub async fn fail2ban_version<R: Runner + ?Sized>(r: &R) -> String {
    if !command_exists(r, FAIL2BAN_CLIENT_BIN).await {
        return String::new();
    }
    match run(r, &format!("{FAIL2BAN_CLIENT_BIN} --version 2>&1")).await {
        Ok(out) => out.split('\n').next().unwrap_or("").trim().to_string(),
        Err(_) => String::new(),
    }
}

async fn fail2ban_running<R: Runner + ?Sized>(r: &R) -> bool {
    if systemd_present(r).await && active_unit_no_sudo(r, "fail2ban.service").await {
        return true;
    }
    if command_exists(r, "service").await
        && run(r, "sudo -n service fail2ban status >/dev/null 2>&1")
            .await
            .is_ok()
    {
        return true;
    }
    match run(r, &format!("sudo -n {FAIL2BAN_CLIENT_BIN} ping 2>&1")).await {
        Ok(out) => out.to_lowercase().contains("pong"),
        Err(_) => false,
    }
}

/// 返回当前启用的 jail 名称。
async fn list_jails<R: Runner + ?Sized>(r: &R) -> Result<Vec<String>, SecurityError> {
    let out = run(r, &format!("sudo -n {FAIL2BAN_CLIENT_BIN} status 2>&1"))
        .await
        .map_err(|err| SecurityError::Other(format!("读取 fail2ban 状态失败: {err}")))?;
    let lower = out.to_lowercase();
    const MARKER: &str = "jail list:";
    let Some(idx) = lower.find(MARKER) else {
        return Ok(Vec::new());
    };
    let rest = &out[idx + MARKER.len()..];
    // Jail 列表在行尾，可能带制表符或换行。
    let line = rest.split('\n').next().unwrap_or("").trim();
    if line.is_empty() {
        return Ok(Vec::new());
    }
    let mut jails: Vec<String> = Vec::new();
    for part in line.split(',') {
        let part = part.trim();
        if !part.is_empty() && validate_jail(part).is_ok() {
            jails.push(part.to_string());
        }
    }
    jails.sort();
    Ok(jails)
}

/// 解析 `fail2ban-client status <jail>` 的树形输出。
fn parse_jail_status(jail: &str, raw: &str) -> JailStatus {
    let mut st = JailStatus {
        jail: jail.to_string(),
        ..Default::default()
    };
    for line in raw.split('\n') {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // 去掉 `|`、反引号、`-`、空格、制表符等树形字符。
        let line = line.trim_start_matches(['|', '`', '-', ' ', '\t']);
        let Some(idx) = line.find(':') else {
            continue;
        };
        let key = line[..idx].trim().to_lowercase();
        let val = line[idx + 1..].trim();
        match key.as_str() {
            "currently failed" => st.currently_failed = first_int(val),
            "total failed" => st.total_failed = first_int(val),
            "currently banned" => st.currently_banned = first_int(val),
            "total banned" => st.total_banned = first_int(val),
            "banned ip list" => {
                for ip in val.split_whitespace() {
                    if !ip.is_empty() {
                        st.banned_ips.push(ip.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    st.banned_ips.sort();
    st
}

/// 等价于 `strconv.Atoi(strings.Fields(val + " 0")[0])`：解析失败视为 0。
fn first_int(val: &str) -> i64 {
    val.split_whitespace()
        .next()
        .unwrap_or("0")
        .parse::<i64>()
        .unwrap_or(0)
}

async fn jail_params<R: Runner + ?Sized>(r: &R, jail: &str) -> BTreeMap<String, String> {
    let mut params = BTreeMap::new();
    for p in FAIL2BAN_PARAMS {
        let out = match run(
            r,
            &format!("sudo -n {FAIL2BAN_CLIENT_BIN} get {jail} {p} 2>/dev/null"),
        )
        .await
        {
            Ok(out) => out,
            Err(_) => continue,
        };
        let v = last_token(&out);
        if !v.is_empty() {
            params.insert(p.to_string(), v);
        }
    }
    params
}

fn last_token(s: &str) -> String {
    s.split_whitespace().last().unwrap_or("").to_string()
}

async fn docker_present<R: Runner + ?Sized>(r: &R) -> bool {
    run(r, "test -f /.dockerenv || test -S /var/run/docker.sock")
        .await
        .is_ok()
}

/// 支持的包管理器（按探测顺序）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PackageManager {
    Apt,
    Dnf,
    Yum,
    Zypper,
    Apk,
}

impl PackageManager {
    fn label(self) -> &'static str {
        match self {
            Self::Apt => "apt-get",
            Self::Dnf => "dnf",
            Self::Yum => "yum",
            Self::Zypper => "zypper",
            Self::Apk => "apk",
        }
    }

    fn install_command(self) -> &'static str {
        match self {
            Self::Apt => "sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban",
            Self::Dnf => "sudo -n dnf install -y fail2ban",
            Self::Yum => "sudo -n yum install -y fail2ban",
            Self::Zypper => "sudo -n zypper --non-interactive install fail2ban",
            Self::Apk => "sudo -n apk add fail2ban",
        }
    }
}

async fn detect_package_manager<R: Runner + ?Sized>(r: &R) -> Option<PackageManager> {
    for (pm, bin) in [
        (PackageManager::Apt, "apt-get"),
        (PackageManager::Dnf, "dnf"),
        (PackageManager::Yum, "yum"),
        (PackageManager::Zypper, "zypper"),
        (PackageManager::Apk, "apk"),
    ] {
        if command_exists(r, bin).await {
            return Some(pm);
        }
    }
    None
}

fn missing_package_output(output: &str) -> bool {
    let lower = output.to_lowercase();
    lower.contains("unable to locate package")
        || lower.contains("no match for argument")
        || lower.contains("no package")
        || lower.contains("package 'fail2ban' not found")
        || lower.contains("not found in repositories")
}

/// 安装并启用 fail2ban。
///
/// 已安装时只做启用与启动，方便“未运行”状态下直接恢复服务。
/// 安装使用系统包管理器，全部命令通过 `sudo -n` 执行。
/// 将封禁动作切换到 Docker 的 DOCKER-USER 链，使容器端口转发流量也能被拦截。
///
/// 写入 `/etc/fail2ban/jail.d/guardshell-docker.local`，用 `fail2ban-client -t`
/// 校验后重启服务；校验失败会删除新文件，避免破坏现有配置。
pub async fn fix_docker_action<R: Runner + ?Sized>(r: &R) -> Result<OpResult, SecurityError> {
    if !command_exists(r, FAIL2BAN_CLIENT_BIN).await {
        return Err(SecurityError::Other("远端未安装 fail2ban".into()));
    }
    if !fail2ban_running(r).await {
        return Err(SecurityError::Other(
            "fail2ban 服务未运行，请先启动 fail2ban".into(),
        ));
    }
    if run(r, "sudo -n iptables -w 5 -S DOCKER-USER 2>&1")
        .await
        .is_err()
    {
        return Err(SecurityError::Other(
            "未找到 DOCKER-USER 链，Docker 可能未运行；请确认 Docker 正在运行后重试".into(),
        ));
    }

    let content = "[DEFAULT]\nbanaction = iptables-multiport[chain=\"DOCKER-USER\"]\nbanaction_allports = iptables-allports[chain=\"DOCKER-USER\"]\n";
    let mut res = OpResult::new("");
    write_file_root(r, DOCKER_ACTION_FILE, content).await?;

    if let Err(err) = run(r, "sudo -n fail2ban-client -t 2>&1").await {
        let _ = remove_file_root(r, DOCKER_ACTION_FILE).await;
        return Err(SecurityError::Other(format!(
            "fail2ban 配置校验失败，已回滚 DOCKER-USER 配置: {err}"
        )));
    }
    res.add_step("已写入 DOCKER-USER 封禁动作配置并通过 fail2ban 校验");

    if systemd_present(r).await {
        run(r, "sudo -n systemctl restart fail2ban").await?;
        res.add_step("已重启 fail2ban");
    } else if command_exists(r, "service").await {
        run(r, "sudo -n service fail2ban restart").await?;
        res.add_step("已通过 service 重启 fail2ban");
    } else {
        return Err(SecurityError::Other(
            "未找到 systemd 或 service，无法重启 fail2ban 使配置生效".into(),
        ));
    }

    if !fail2ban_running(r).await {
        res.add_warning("配置已写入，但 fail2ban 未确认恢复运行，请检查服务日志");
    } else {
        res.add_warning(
            "DOCKER-USER 链只影响新连接；已有的 ESTABLISHED 连接不会被立即切断".to_string(),
        );
    }
    res.message = "Docker 封禁动作已切换到 DOCKER-USER 链".to_string();
    Ok(res)
}

pub async fn install_fail2ban<R: Runner + ?Sized>(r: &R) -> Result<OpResult, SecurityError> {
    let mut res = OpResult::new("");
    let already_installed = command_exists(r, FAIL2BAN_CLIENT_BIN).await;

    if !already_installed {
        let pm = detect_package_manager(r).await.ok_or_else(|| {
            SecurityError::Other(
                "未找到支持的包管理器（apt-get / dnf / yum / zypper / apk），请手动安装 fail2ban"
                    .into(),
            )
        })?;
        res.add_step(format!("使用 {} 安装 fail2ban", pm.label()));
        let cmd = pm.install_command();
        match run(r, cmd).await {
            Ok(_) => {}
            Err(err) if pm == PackageManager::Apt && missing_package_output(err.output()) => {
                // 软件源索引过期时先刷新一次再重试。
                res.add_warning("软件源索引可能过期，已执行 apt-get update 后重试");
                run(r, "sudo -n apt-get update").await?;
                run(r, cmd).await?;
            }
            Err(err) => return Err(err),
        }
        if !command_exists(r, FAIL2BAN_CLIENT_BIN).await {
            return Err(SecurityError::Other(
                "安装命令已结束，但仍未找到 fail2ban-client；请确认目标机软件源可用".into(),
            ));
        }
        res.add_step("fail2ban 安装完成");
    } else {
        res.add_step("fail2ban 已安装，跳过安装步骤");
    }

    if systemd_present(r).await {
        match run(r, "sudo -n systemctl enable --now fail2ban").await {
            Ok(_) => res.add_step("已设置开机自启并启动 fail2ban"),
            Err(systemd_err) => {
                // 容器或 WSL 里可能只有 systemctl 命令而没有运行中的 systemd。
                if command_exists(r, "service").await
                    && run(r, "sudo -n service fail2ban start").await.is_ok()
                {
                    res.add_step("systemd 不可用，已通过 service 启动 fail2ban");
                    res.add_warning("systemd 未运行，无法保证开机自启；请在宿主环境确认启动方式");
                } else {
                    return Err(systemd_err);
                }
            }
        }
    } else if command_exists(r, "service").await {
        run(r, "sudo -n service fail2ban start").await?;
        res.add_step("已通过 service 启动 fail2ban");
        res.add_warning("未检测到 systemd，无法保证开机自启，请确认系统启动脚本");
    } else {
        res.add_warning("未检测到 systemd 或 service，需自行设置 fail2ban 开机启动");
    }

    if fail2ban_running(r).await {
        res.message = if already_installed {
            "fail2ban 已在运行".to_string()
        } else {
            "fail2ban 已安装并启用".to_string()
        };
    } else {
        res.message = "fail2ban 已安装".to_string();
        res.add_warning(
            "服务尚未确认运行；请检查 fail2ban 日志或 service/systemctl 状态后重试".to_string(),
        );
    }
    Ok(res)
}

/// 汇总 fail2ban 状态。未安装时返回 `installed = false` 而不是错误。
pub async fn report_fail2ban<R: Runner + ?Sized>(r: &R) -> Result<Fail2banStatus, SecurityError> {
    let mut st = Fail2banStatus::default();
    if !command_exists(r, FAIL2BAN_CLIENT_BIN).await {
        return Ok(st);
    }
    st.installed = true;
    st.version = fail2ban_version(r).await;
    st.running = fail2ban_running(r).await;
    if systemd_present(r).await && active_unit_no_sudo(r, "fail2ban.service").await {
        st.service_unit = "fail2ban.service".to_string();
    }
    if !st.running {
        return Ok(st);
    }

    let jails = list_jails(r).await?;
    for jail in jails {
        let out = match run(
            r,
            &format!("sudo -n {FAIL2BAN_CLIENT_BIN} status {jail} 2>&1"),
        )
        .await
        {
            Ok(out) => out,
            Err(_) => continue,
        };
        let mut js = parse_jail_status(&jail, &out);
        js.params = jail_params(r, &jail).await;
        st.jails.push(js);
    }

    let (whitelist, whitelist_in) = read_whitelist(r).await;
    st.whitelist = whitelist;
    st.whitelist_in = whitelist_in;
    if st.jails.is_empty() {
        st.warnings.push(
            "没有发现启用的 jail；请检查 /etc/fail2ban/jail.local 或 jail.d 配置".to_string(),
        );
    }
    if docker_present(r).await {
        st.docker = true;
        st.docker_fixed = run(
            r,
            &format!(
                "test -e {} && echo yes || echo no",
                shell_quote(DOCKER_ACTION_FILE)
            ),
        )
        .await
        .map(|out| out.contains("yes"))
        .unwrap_or(false);
        if st.docker_fixed {
            st.warnings.push(
                "检测到 Docker：已将封禁动作切换到 DOCKER-USER 链；如新增 jail，请确认其同样继承该动作"
                    .to_string(),
            );
        } else {
            st.warnings.push(
                "检测到 Docker：容器端口由 DOCKER-USER 链转发，fail2ban 的 iptables 动作可能不生效；可点击“修复 Docker 封禁”把规则写入 DOCKER-USER 链，或改用 firewalld / nftables 方案"
                    .to_string(),
            );
        }
    }
    Ok(st)
}

// --- 封禁 / 解封 ---

async fn check_jail_running<R: Runner + ?Sized>(r: &R, jail: &str) -> Result<(), SecurityError> {
    validate_jail(jail).map_err(SecurityError::Other)?;
    if !command_exists(r, FAIL2BAN_CLIENT_BIN).await {
        return Err(SecurityError::Other(
            "远端未安装 fail2ban（未找到 fail2ban-client）".into(),
        ));
    }
    if !fail2ban_running(r).await {
        return Err(SecurityError::Other(
            "fail2ban 服务未运行，请先启动 fail2ban".into(),
        ));
    }
    Ok(())
}

/// 手动封禁 IP。fail2ban 的封禁是运行态操作，会写入 fail2ban 数据库并持久于 bantime 时间内。
pub async fn ban_ip<R: Runner + ?Sized>(
    r: &R,
    jail: &str,
    ip: &str,
    force: bool,
) -> Result<OpResult, SecurityError> {
    check_jail_running(r, jail).await?;
    let target = parse_target(ip).map_err(SecurityError::Other)?;
    if target.range {
        return Err(SecurityError::Other(
            "不能在 fail2ban 中封禁整个网段，请封禁单个 IP".into(),
        ));
    }
    if is_loopback(&target.host) && !force {
        return Err(SecurityError::Other(format!(
            "拒绝封禁回环地址 {}（如确需继续请勾选强制）",
            target.host
        )));
    }

    let mut res = OpResult::new(format!("已在 {jail} 中封禁 {}", target.host));
    run(
        r,
        &format!(
            "sudo -n {FAIL2BAN_CLIENT_BIN} set {jail} banip {} 2>&1",
            shell_quote(&target.host)
        ),
    )
    .await
    .map_err(|err| SecurityError::Other(format!("封禁 {} 失败: {err}", target.host)))?;

    // 校验是否生效。
    if let Ok(out) = run(r, &format!("sudo -n {FAIL2BAN_CLIENT_BIN} status {jail}")).await {
        let js = parse_jail_status(jail, &out);
        let found = js.banned_ips.contains(&target.host);
        if !found {
            res.add_warning("命令已执行，但在封禁列表中未找到该 IP，请手动确认");
        } else {
            res.add_step(format!("已确认 {} 出现在 {jail} 的封禁列表中", target.host));
        }
    }
    Ok(res)
}

/// 解封 IP。
pub async fn unban_ip<R: Runner + ?Sized>(
    r: &R,
    jail: &str,
    ip: &str,
) -> Result<OpResult, SecurityError> {
    check_jail_running(r, jail).await?;
    let target = parse_target(ip).map_err(SecurityError::Other)?;
    if target.range {
        return Err(SecurityError::Other("请填写单个 IP，而不是网段".into()));
    }
    let mut res = OpResult::new(format!("已在 {jail} 中解封 {}", target.host));
    run(
        r,
        &format!(
            "sudo -n {FAIL2BAN_CLIENT_BIN} set {jail} unbanip {} 2>&1",
            shell_quote(&target.host)
        ),
    )
    .await
    .map_err(|err| SecurityError::Other(format!("解封 {} 失败: {err}", target.host)))?;
    res.add_step("已执行 unbanip");
    Ok(res)
}

/// 解封某个 jail 的全部 IP。
pub async fn unban_all<R: Runner + ?Sized>(r: &R, jail: &str) -> Result<OpResult, SecurityError> {
    check_jail_running(r, jail).await?;
    let out = run(r, &format!("sudo -n {FAIL2BAN_CLIENT_BIN} status {jail}")).await?;
    let js = parse_jail_status(jail, &out);
    let mut res = OpResult::new(format!("已解封 {jail} 中的 {} 个 IP", js.banned_ips.len()));
    for ip in &js.banned_ips {
        if let Err(err) = run(
            r,
            &format!(
                "sudo -n {FAIL2BAN_CLIENT_BIN} set {jail} unbanip {}",
                shell_quote(ip)
            ),
        )
        .await
        {
            res.add_warning(format!("解封 {ip} 失败: {err}"));
        }
    }
    Ok(res)
}

// --- 参数调整与持久化 ---

/// 修改 jail 参数并写入持久化文件。
///
/// 先写持久化配置再 reload，避免「运行态已改、重启后丢失」的中间状态。
pub async fn set_fail2ban_param<R: Runner + ?Sized>(
    r: &R,
    jail: &str,
    param: &str,
    value: &str,
) -> Result<OpResult, SecurityError> {
    check_jail_running(r, jail).await?;
    let param = param.trim();
    let value = value.trim();
    validate_fail2ban_value(param, value).map_err(SecurityError::Other)?;

    let mut res = OpResult::new(format!("已将 {jail} 的 {param} 设置为 {value}"));

    let (old_content, exists) = read_file(r, FAIL2BAN_PERSIST_FILE).await?;
    let mut backup = String::new();
    if exists {
        backup = backup_file(r, FAIL2BAN_PERSIST_FILE)
            .await
            .map_err(|err| SecurityError::Other(format!("写入前备份失败，已中止: {err}")))?;
        res.backup = backup.clone();
        res.add_step(format!("已备份 {FAIL2BAN_PERSIST_FILE} 到 {backup}"));
    }

    let mut kv = BTreeMap::new();
    kv.insert(param.to_string(), value.to_string());
    let new_content = merge_ini_section(&old_content, jail, &kv);
    write_file_root(r, FAIL2BAN_PERSIST_FILE, &new_content).await?;
    res.add_step(format!("已写入持久化配置 {FAIL2BAN_PERSIST_FILE}"));

    if let Err(err) = run(
        r,
        &format!("sudo -n {FAIL2BAN_CLIENT_BIN} reload {jail} 2>&1"),
    )
    .await
    {
        // reload 失败则整体回滚。
        if exists {
            let _ = restore_file(r, &backup, FAIL2BAN_PERSIST_FILE).await;
        } else {
            let _ = remove_file_root(r, FAIL2BAN_PERSIST_FILE).await;
        }
        let _ = run(r, &format!("sudo -n {FAIL2BAN_CLIENT_BIN} reload 2>&1")).await;
        return Err(SecurityError::Other(format!(
            "重载 fail2ban 配置失败，已回滚: {err}"
        )));
    }
    res.add_step(format!("fail2ban 已重载 {jail}"));

    let got = jail_params(r, jail).await;
    if let Some(got) = got.get(param) {
        if !got.is_empty() {
            if got != value {
                res.add_warning(format!(
                    "当前运行值为 {got}，与写入值 {value} 不一致（可能被其他配置覆盖）"
                ));
            } else {
                res.add_step(format!("已确认运行值: {param} = {got}"));
            }
        }
    }
    Ok(res)
}

// --- 白名单 ---

fn is_loopback(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1"
}

/// 读取 ignoreip 白名单。优先读 GuardShell 持久化文件，其次汇总各 jail。
async fn read_whitelist<R: Runner + ?Sized>(r: &R) -> (Vec<String>, String) {
    if let Ok((content, true)) = read_file(r, FAIL2BAN_PERSIST_FILE).await {
        if let Some(v) = ini_get(&content, "DEFAULT", "ignoreip") {
            return (parse_ip_list(&v), FAIL2BAN_PERSIST_FILE.to_string());
        }
    }
    // 汇总所有 jail 的白名单。
    let mut seen: HashSet<String> = HashSet::new();
    let mut list: Vec<String> = Vec::new();
    if let Ok(jails) = list_jails(r).await {
        for jail in jails {
            let out = match run(
                r,
                &format!("sudo -n {FAIL2BAN_CLIENT_BIN} get {jail} ignoreip 2>/dev/null"),
            )
            .await
            {
                Ok(out) => out,
                Err(_) => continue,
            };
            for ip in parse_ip_list(&out) {
                if seen.insert(ip.clone()) {
                    list.push(ip);
                }
            }
        }
    }
    list.sort();
    (list, "各 jail 的 ignoreip 汇总".to_string())
}

fn is_hostname(token: &str) -> bool {
    if token.len() < 3 || !token.contains('.') {
        return false;
    }
    if !token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return false;
    }
    let Some(last) = token.rsplit('.').next() else {
        return false;
    };
    last.len() >= 2 && last.chars().all(|c| c.is_ascii_alphabetic())
}

fn is_ip_or_cidr(token: &str) -> bool {
    let token = token.trim_matches(|c: char| c == '|' || c == ',' || c == '-');
    if token.is_empty() {
        return false;
    }
    let (addr, prefix) = match token.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (token, None),
    };
    let Ok(addr) = addr.parse::<std::net::IpAddr>() else {
        return false;
    };
    if let Some(prefix) = prefix {
        let Ok(prefix) = prefix.parse::<u8>() else {
            return false;
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return false;
        }
    }
    true
}

/// 解析 ignoreip 值，也兼容 `fail2ban-client get <jail> ignoreip` 的带说明文本输出。
fn parse_ip_list(s: &str) -> Vec<String> {
    let mut out: Vec<String> = s
        .lines()
        .flat_map(|line| {
            let line = line.trim();
            let line = line.strip_prefix('|').unwrap_or(line).trim();
            let line = line.strip_prefix("- ").unwrap_or(line).trim();
            line.split(|c: char| c == ',' || c.is_whitespace())
        })
        .filter(|token| !token.is_empty() && !token.starts_with('#'))
        .filter(|token| is_ip_or_cidr(token) || is_hostname(token))
        .map(|token| {
            token
                .trim_matches(|c: char| c == '|' || c == ',' || c == '-')
                .to_string()
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// 将 IP/网段加入 fail2ban 的 ignoreip 白名单。
pub async fn add_whitelist<R: Runner + ?Sized>(r: &R, ip: &str) -> Result<OpResult, SecurityError> {
    if !command_exists(r, FAIL2BAN_CLIENT_BIN).await {
        return Err(SecurityError::Other(
            "远端未安装 fail2ban（未找到 fail2ban-client）".into(),
        ));
    }
    let target = parse_target(ip).map_err(SecurityError::Other)?;
    let entry = target.display.clone();
    let (mut list, _) = read_whitelist(r).await;
    if list.contains(&entry) {
        return Ok(OpResult::new(format!("{entry} 已在白名单中")));
    }
    list.push(entry.clone());
    list.sort();
    write_whitelist(r, &list, &format!("已将 {entry} 加入 fail2ban 白名单")).await
}

/// 从白名单移除 IP/网段。
pub async fn remove_whitelist<R: Runner + ?Sized>(
    r: &R,
    ip: &str,
) -> Result<OpResult, SecurityError> {
    if !command_exists(r, FAIL2BAN_CLIENT_BIN).await {
        return Err(SecurityError::Other(
            "远端未安装 fail2ban（未找到 fail2ban-client）".into(),
        ));
    }
    let target = parse_target(ip).map_err(SecurityError::Other)?;
    let entry = target.display.clone();
    let (list, _) = read_whitelist(r).await;
    let kept: Vec<String> = list.iter().filter(|e| **e != entry).cloned().collect();
    if kept.len() == list.len() {
        return Ok(OpResult::new(format!("{entry} 不在白名单中")));
    }
    if kept.is_empty() {
        return Err(SecurityError::Other(
            "白名单不能为空，请至少保留一个地址".into(),
        ));
    }
    write_whitelist(r, &kept, &format!("已将 {entry} 从 fail2ban 白名单移除")).await
}

async fn write_whitelist<R: Runner + ?Sized>(
    r: &R,
    list: &[String],
    msg: &str,
) -> Result<OpResult, SecurityError> {
    let mut res = OpResult::new(msg.to_string());
    let (old_content, exists) = read_file(r, FAIL2BAN_PERSIST_FILE).await?;
    let mut backup = String::new();
    if exists {
        backup = backup_file(r, FAIL2BAN_PERSIST_FILE).await?;
        res.backup = backup.clone();
    }
    let value = list.join(" ");
    let mut kv = BTreeMap::new();
    kv.insert("ignoreip".to_string(), value);
    let new_content = merge_ini_section(&old_content, "DEFAULT", &kv);
    write_file_root(r, FAIL2BAN_PERSIST_FILE, &new_content).await?;
    if let Err(err) = run(r, &format!("sudo -n {FAIL2BAN_CLIENT_BIN} reload 2>&1")).await {
        if exists {
            let _ = restore_file(r, &backup, FAIL2BAN_PERSIST_FILE).await;
        } else {
            let _ = remove_file_root(r, FAIL2BAN_PERSIST_FILE).await;
        }
        let _ = run(r, &format!("sudo -n {FAIL2BAN_CLIENT_BIN} reload 2>&1")).await;
        return Err(SecurityError::Other(format!(
            "重载 fail2ban 配置失败，已回滚: {err}"
        )));
    }
    res.add_step(format!("已写入 {FAIL2BAN_PERSIST_FILE} 并重载 fail2ban"));
    Ok(res)
}

// --- INI 合并（保留注释与其他配置）---

/// 读取 INI 文件中某节的键值。
fn ini_get(content: &str, section: &str, key: &str) -> Option<String> {
    let mut cur = String::new();
    for line in content.split('\n') {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            cur = t[1..t.len() - 1].trim().to_string();
            continue;
        }
        if !cur.eq_ignore_ascii_case(section) {
            continue;
        }
        if let Some(idx) = t.find('=') {
            if idx > 0 {
                let k = t[..idx].trim();
                if k.eq_ignore_ascii_case(key) {
                    return Some(t[idx + 1..].trim().to_string());
                }
            }
        }
    }
    None
}

fn leading_ws(line: &str) -> &str {
    &line[..line.len() - line.trim_start_matches([' ', '\t']).len()]
}

/// 在 content 的指定节中合并键值，保留注释和其他内容。节不存在时追加到文件末尾。
fn merge_ini_section(content: &str, section: &str, kv: &BTreeMap<String, String>) -> String {
    let mut content = content.to_string();
    if content.trim().is_empty() {
        content = "# 由 GuardShell 管理\n".to_string();
    }
    let normalized = content.replace("\r\n", "\n");
    let mut lines: Vec<String> = normalized.split('\n').map(|s| s.to_string()).collect();
    let mut cur = String::new();
    let mut section_start: isize = -1;
    let mut section_end = lines.len();
    let mut inserted: HashSet<String> = HashSet::new();

    for i in 0..lines.len() {
        let line = lines[i].clone();
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') && t.len() >= 2 {
            if section_start >= 0 && section_end == lines.len() {
                section_end = i;
            }
            cur = t[1..t.len() - 1].trim().to_string();
            if cur.eq_ignore_ascii_case(section) {
                section_start = i as isize;
            }
            continue;
        }
        if section_start < 0 || !cur.eq_ignore_ascii_case(section) {
            continue;
        }
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if let Some(idx) = t.find('=') {
            if idx > 0 {
                let k = t[..idx].trim();
                for (want, val) in kv {
                    if k.eq_ignore_ascii_case(want) {
                        lines[i] = format!("{}{want} = {val}", leading_ws(&line));
                        inserted.insert(want.clone());
                    }
                }
            }
        }
    }

    if section_start < 0 {
        // 追加新节。
        let mut b = lines.join("\n");
        if !b.ends_with('\n') {
            b.push('\n');
        }
        b.push('\n');
        b.push('[');
        b.push_str(section);
        b.push_str("]\n");
        for (k, v) in kv {
            b.push_str(&format!("{k} = {v}\n"));
        }
        return b;
    }

    // 在节内追补缺失的键（放在节末尾，即下一个 section 之前）。
    let missing: Vec<String> = kv
        .iter()
        .filter(|(k, _)| !inserted.contains(*k))
        .map(|(k, v)| format!("{k} = {v}"))
        .collect();
    if missing.is_empty() {
        return lines.join("\n");
    }
    // 去掉节尾的空行后再插入，保持整洁。
    let mut end = section_end;
    while end > (section_start as usize) + 1 && lines[end - 1].trim().is_empty() {
        end -= 1;
    }
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + missing.len());
    out.extend(lines[..end].iter().cloned());
    out.extend(missing);
    out.extend(lines[end..].iter().cloned());
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::ExecError;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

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

    #[test]
    fn merge_ini_section_keeps_other_sections() {
        let content = "[DEFAULT]\nignoreip = 127.0.0.1/8\nbantime = 600\n\n[sshd]\nmaxretry = 3\n\n[nginx]\nenabled = true\n";
        let mut kv = BTreeMap::new();
        kv.insert("bantime".to_string(), "1h".to_string());
        kv.insert("maxretry".to_string(), "5".to_string());
        let out = merge_ini_section(content, "sshd", &kv);

        assert!(out.contains("maxretry = 5"), "maxretry 未更新: {out:?}");
        assert!(out.contains("bantime = 1h"), "bantime 未写入: {out:?}");
        // DEFAULT 节中的 bantime 不应被改动。
        assert!(out.contains("bantime = 600"), "DEFAULT 节被误改: {out:?}");
        // 新键应插入 sshd 节内。
        assert!(
            out.find("bantime = 1h").expect("含 bantime") < out.find("[nginx]").expect("含 nginx"),
            "新键应插入 sshd 节内: {out:?}"
        );
    }

    #[test]
    fn merge_ini_section_appends_missing_section() {
        let mut kv = BTreeMap::new();
        kv.insert("enabled".to_string(), "true".to_string());
        let out = merge_ini_section("[DEFAULT]\nfoo = bar\n", "sshd", &kv);
        assert!(out.contains("[sshd]"), "{out:?}");
        assert!(out.contains("enabled = true"), "{out:?}");

        let out = merge_ini_section("", "sshd", &kv);
        assert!(out.contains("[sshd]"), "{out:?}");
        assert!(out.contains("enabled = true"), "{out:?}");
    }

    #[test]
    fn ini_get_reads_values() {
        let content = "# c\n[DEFAULT]\nignoreip = 127.0.0.1/8 10.0.0.0/8\n\n[sshd]\nbantime = 1h\n";
        assert_eq!(
            ini_get(content, "DEFAULT", "ignoreip").as_deref(),
            Some("127.0.0.1/8 10.0.0.0/8")
        );
        assert_eq!(ini_get(content, "sshd", "BANTIME").as_deref(), Some("1h"));
        assert_eq!(ini_get(content, "nginx", "bantime"), None);
    }

    #[test]
    fn parse_jail_status_matches_go() {
        let raw = "Status for the jail: sshd\n\
                   |- Filter\n\
                   |  |- Currently failed:\t2\n\
                   |  |- Total failed:\t10\n\
                   |  `- File list:\t/var/log/auth.log\n\
                   `- Actions\n\
                   \x20  |- Currently banned:\t1\n\
                   \x20  |- Total banned:\t3\n\
                   \x20  `- Banned IP list:\t5.6.7.8 1.2.3.4\n";
        let st = parse_jail_status("sshd", raw);
        assert_eq!(st.jail, "sshd");
        assert_eq!(st.currently_failed, 2);
        assert_eq!(st.total_failed, 10);
        assert_eq!(st.currently_banned, 1);
        assert_eq!(st.total_banned, 3);
        assert_eq!(st.banned_ips, vec!["1.2.3.4", "5.6.7.8"]);
    }

    #[test]
    fn parse_ip_list_matches_go() {
        assert_eq!(
            parse_ip_list("1.2.3.4, 5.6.7.8  2001:db8::1"),
            vec!["1.2.3.4", "2001:db8::1", "5.6.7.8"]
        );
    }

    #[test]
    fn parse_ip_list_ignores_client_explanatory_text() {
        let out = "These IP addresses/networks are ignored:\n|  - 127.0.0.1/8\n|  - ::1";
        assert_eq!(parse_ip_list(out), vec!["127.0.0.1/8", "::1"]);
    }

    #[tokio::test]
    async fn report_returns_not_installed_without_fail2ban() {
        let fake = FakeRunner::new();
        fake.push_err("", 1); // command -v fail2ban-client
        let st = report_fail2ban(&fake).await.expect("report_fail2ban");
        assert!(!st.installed);
        assert!(!st.running);
        assert!(st.jails.is_empty());
        assert!(st.warnings.is_empty());
    }

    #[tokio::test]
    async fn install_uses_apt_and_enables_service() {
        let fake = FakeRunner::new();
        fake.push_err("", 1); // command -v fail2ban-client
        fake.push_ok(""); // command -v apt-get
        fake.push_ok(""); // apt-get install
        fake.push_ok(""); // command -v fail2ban-client (verify)
        fake.push_ok(""); // command -v systemctl
        fake.push_ok(""); // systemctl enable --now
        fake.push_ok(""); // command -v systemctl (running check)
        fake.push_ok(""); // command -v systemctl (active_unit_no_sudo)
        fake.push_ok(""); // systemctl is-active
        let res = install_fail2ban(&fake).await.expect("install_fail2ban");
        assert!(res.message.contains("已安装并启用"), "{}", res.message);
        let commands = fake.commands();
        assert!(commands
            .iter()
            .any(|c| c.contains("apt-get install -y fail2ban")));
        assert!(commands
            .iter()
            .any(|c| c.contains("systemctl enable --now fail2ban")));
    }

    #[tokio::test]
    async fn install_without_package_manager_reports_error() {
        let fake = FakeRunner::new();
        for _ in 0..6 {
            fake.push_err("", 1); // fail2ban-client + 5 个包管理器
        }
        let err = install_fail2ban(&fake)
            .await
            .expect_err("没有包管理器时应报错");
        assert!(err.to_string().contains("未找到支持的包管理器"), "{err}");
    }

    #[tokio::test]
    async fn install_existing_fail2ban_only_enables() {
        let fake = FakeRunner::new();
        fake.push_ok(""); // command -v fail2ban-client
        fake.push_ok(""); // command -v systemctl
        fake.push_ok(""); // systemctl enable
        fake.push_ok(""); // command -v systemctl
        fake.push_ok(""); // command -v systemctl (active_unit_no_sudo)
        fake.push_ok(""); // systemctl is-active
        let res = install_fail2ban(&fake).await.expect("install_fail2ban");
        assert!(res.message.contains("已在运行"), "{}", res.message);
        assert!(!fake
            .commands()
            .iter()
            .any(|c| c.contains("apt-get install")));
    }

    #[tokio::test]
    async fn ban_loopback_is_refused_without_force() {
        let fake = FakeRunner::new();
        fake.push_ok(""); // command -v fail2ban-client
        fake.push_err("", 1); // command -v systemctl
        fake.push_err("", 1); // command -v service
        fake.push_ok("pong"); // fail2ban-client ping
        let err = ban_ip(&fake, "sshd", "127.0.0.1", false)
            .await
            .expect_err("应拒绝封禁回环地址");
        let msg = err.to_string();
        assert!(msg.contains("拒绝封禁回环地址 127.0.0.1"), "{msg}");
        // 拒绝后不应执行任何 banip 命令。
        assert!(!fake.commands().iter().any(|c| c.contains("banip")));
    }

    #[tokio::test]
    async fn ban_rejects_cidr_range() {
        let fake = FakeRunner::new();
        fake.push_ok(""); // command -v fail2ban-client
        fake.push_err("", 1); // command -v systemctl
        fake.push_err("", 1); // command -v service
        fake.push_ok("pong"); // fail2ban-client ping
        let err = ban_ip(&fake, "sshd", "10.0.0.0/8", true)
            .await
            .expect_err("fail2ban 不接受网段");
        assert!(err.to_string().contains("不能在 fail2ban 中封禁整个网段"));
        assert_eq!(fake.pending(), 0);
    }

    #[tokio::test]
    async fn set_param_rejects_bad_value_before_any_write() {
        let fake = FakeRunner::new();
        fake.push_ok(""); // command -v fail2ban-client
        fake.push_err("", 1); // command -v systemctl
        fake.push_err("", 1); // command -v service
        fake.push_ok("pong"); // fail2ban-client ping
        let err = set_fail2ban_param(&fake, "sshd", "bantime", "abc")
            .await
            .expect_err("非法时间值应被拒绝");
        assert!(err.to_string().contains("bantime 必须是整数秒"));
        assert!(!fake.commands().iter().any(|c| c.contains("base64")));
    }
}
