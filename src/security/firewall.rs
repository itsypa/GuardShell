//! 防火墙探测与 IP 黑白名单管理。
//!
//! 本文件是 Go `internal/security/firewall.go` 的逐行为移植：
//! - 按 firewalld > ufw > iptables 的顺序探测当前生效的防火墙；
//! - 只管理带 GuardShell 标记（注释 / comment 匹配模块）的规则，避免误删用户规则；
//! - 封禁/放行前做「自锁」与「黑白名单冲突」检查；
//! - iptables 规则尽力持久化（netfilter-persistent / /etc/iptables / 明确警告）。

use std::collections::HashSet;
use std::net::IpAddr;

use super::runner::{command_exists, run, shell_quote, sudo_sh, OpResult, Runner, SecurityError};
use super::validate::{parse_target, validate_port, Target};

/// 远端使用的防火墙实现。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallKind {
    Firewalld,
    Ufw,
    Iptables,
    #[default]
    None,
}

impl std::fmt::Display for FirewallKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            FirewallKind::Firewalld => "firewalld",
            FirewallKind::Ufw => "ufw",
            FirewallKind::Iptables => "iptables",
            FirewallKind::None => "none",
        })
    }
}

/// 一条由 GuardShell 管理的规则。
#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRule {
    /// 原始写法（单 IP 不带前缀）。
    pub target: String,
    /// 规范化后的地址。
    pub ip: String,
    /// block / allow
    pub action: String,
    /// 规则来源描述。
    pub source: String,
    pub permanent: bool,
}

/// 防火墙状态快照。
#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallStatus {
    pub kind: FirewallKind,
    pub active: bool,
    pub details: String,
    pub blocked: Vec<FirewallRule>,
    pub allowed: Vec<FirewallRule>,
    pub persist_hint: String,
    /// 当前 iptables 是否具备重启持久化条件（false 时前端提供安装入口）。
    pub persist_ready: bool,
    pub warnings: Vec<String>,
}

const COMMENT_BLOCK: &str = "GuardShell:block";
const COMMENT_ALLOW: &str = "GuardShell:allow";

// --- 探测 ---

async fn firewalld_running<R: Runner + ?Sized>(r: &R) -> bool {
    if !command_exists(r, "firewall-cmd").await {
        return false;
    }
    match run(r, "sudo -n firewall-cmd --state 2>&1").await {
        Ok(out) => out.to_lowercase().contains("running"),
        Err(_) => false,
    }
}

async fn ufw_active<R: Runner + ?Sized>(r: &R) -> bool {
    if !command_exists(r, "ufw").await {
        return false;
    }
    match run(r, "LC_ALL=C sudo -n ufw status 2>&1").await {
        Ok(out) => out.to_lowercase().contains("status: active"),
        Err(_) => false,
    }
}

async fn iptables_available<R: Runner + ?Sized>(r: &R) -> bool {
    if !command_exists(r, "iptables").await {
        return false;
    }
    run(r, "sudo -n iptables -w 5 -S INPUT 2>&1").await.is_ok()
}

async fn ip6tables_available<R: Runner + ?Sized>(r: &R) -> bool {
    if !command_exists(r, "ip6tables").await {
        return false;
    }
    run(r, "sudo -n ip6tables -w 5 -S INPUT 2>&1").await.is_ok()
}

/// 按 firewalld > ufw > iptables 的顺序探测当前生效的防火墙。
pub async fn detect_firewall<R: Runner + ?Sized>(r: &R) -> Result<FirewallStatus, SecurityError> {
    let mut st = FirewallStatus {
        kind: FirewallKind::None,
        ..Default::default()
    };
    if firewalld_running(r).await {
        st.kind = FirewallKind::Firewalld;
        st.active = true;
        st.details = "firewalld 正在运行".to_string();
    } else if ufw_active(r).await {
        st.kind = FirewallKind::Ufw;
        st.active = true;
        st.details = "ufw 已启用".to_string();
    } else if iptables_available(r).await {
        st.kind = FirewallKind::Iptables;
        st.active = true;
        st.details = "使用 iptables 直接管理 INPUT 链".to_string();
    } else {
        st.kind = FirewallKind::None;
        st.details = "未检测到 firewalld / ufw / iptables，IP 黑名单功能不可用".to_string();
        return Ok(st);
    }

    match list_firewall_rules(r).await {
        Ok(rules) => {
            st.blocked = rules.blocked;
            st.allowed = rules.allowed;
        }
        Err(err) => st.warnings.push(format!("读取现有规则失败: {err}")),
    }
    let (hint, ready) = persist_hint(st.kind, r).await;
    st.persist_hint = hint;
    st.persist_ready = ready;
    if st.kind == FirewallKind::Iptables && !ready {
        st.warnings.push(
            "未找到 netfilter-persistent 或 /etc/iptables，iptables 规则重启后会丢失；点击“安装持久化并保存”可自动安装并保存当前规则"
                .to_string(),
        );
    }
    Ok(st)
}

async fn persist_hint<R: Runner + ?Sized>(kind: FirewallKind, r: &R) -> (String, bool) {
    match kind {
        FirewallKind::Firewalld => (
            "firewalld 的 --permanent 规则会写入磁盘，重启后仍然生效".to_string(),
            true,
        ),
        FirewallKind::Ufw => (
            "ufw 的规则会写入 /etc/ufw，重启后仍然生效".to_string(),
            true,
        ),
        FirewallKind::Iptables => {
            if command_exists(r, "netfilter-persistent").await {
                return ("将通过 netfilter-persistent save 持久化".to_string(), true);
            }
            if remote_file_exists(r, "/etc/iptables").await.0 {
                return (
                    "将保存到 /etc/iptables/rules.v4 / rules.v6".to_string(),
                    true,
                );
            }
            if remote_file_exists(r, "/etc/sysconfig/iptables").await.0 {
                return ("将通过 service iptables save 持久化".to_string(), true);
            }
            ("规则重启后会丢失".to_string(), false)
        }
        FirewallKind::None => (String::new(), false),
    }
}

/// 探测远端路径是否存在。返回 `(是否存在, 探测是否成功)`。
async fn remote_file_exists<R: Runner + ?Sized>(r: &R, path: &str) -> (bool, bool) {
    match run(
        r,
        &format!("test -e {} && echo yes || echo no", shell_quote(path)),
    )
    .await
    {
        Ok(out) => (out.trim() == "yes", true),
        Err(_) => (false, false),
    }
}

/// 当前 SSH 会话的客户端 IP。
async fn firewall_session_ip<R: Runner + ?Sized>(r: &R) -> String {
    let out = match r.run("echo \"$SSH_CONNECTION\"").await {
        Ok(out) => out,
        Err(_) => return String::new(),
    };
    out.split_whitespace().next().unwrap_or("").to_string()
}

fn target_contains(t: &Target, ip: &str) -> bool {
    if t.host == ip {
        return true;
    }
    if !t.range {
        return false;
    }
    cidr_contains(&t.cidr, ip)
}

/// 等价于 Go 的 `net.ParseCIDR(cidr) -> network.Contains(parse(ip))`。
fn cidr_contains(cidr: &str, ip: &str) -> bool {
    let Ok(ip) = ip.parse::<IpAddr>() else {
        return false;
    };
    let Some((addr, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(addr) = addr.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match (addr, ip) {
        (IpAddr::V4(net), IpAddr::V4(a)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(net) & mask) == (u32::from(a) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(a)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(net) & mask) == (u128::from(a) & mask)
        }
        _ => false,
    }
}

// --- 规则查询 ---

/// 返回 GuardShell 管理的封禁与放行规则。
pub async fn list_firewall_rules<R: Runner + ?Sized>(
    r: &R,
) -> Result<FirewallStatus, SecurityError> {
    let mut st = FirewallStatus {
        kind: FirewallKind::None,
        ..Default::default()
    };
    let kind = detect_kind(r).await?;
    st.kind = kind;
    match kind {
        FirewallKind::Firewalld => {
            let (blocked, allowed) = list_firewalld_rules(r).await?;
            st.blocked = blocked;
            st.allowed = allowed;
        }
        FirewallKind::Ufw => {
            let (blocked, allowed) = list_ufw_rules(r).await?;
            st.blocked = blocked;
            st.allowed = allowed;
        }
        FirewallKind::Iptables => {
            let (blocked, allowed) = list_iptables_rules(r).await?;
            st.blocked = blocked;
            st.allowed = allowed;
        }
        FirewallKind::None => {}
    }
    Ok(st)
}

async fn detect_kind<R: Runner + ?Sized>(r: &R) -> Result<FirewallKind, SecurityError> {
    if firewalld_running(r).await {
        return Ok(FirewallKind::Firewalld);
    }
    if ufw_active(r).await {
        return Ok(FirewallKind::Ufw);
    }
    if iptables_available(r).await {
        return Ok(FirewallKind::Iptables);
    }
    Err(SecurityError::Other(
        "未检测到可用的防火墙（firewalld / ufw / iptables）".into(),
    ))
}

// --- firewalld ---

async fn list_firewalld_rules<R: Runner + ?Sized>(
    r: &R,
) -> Result<(Vec<FirewallRule>, Vec<FirewallRule>), SecurityError> {
    let out = run(r, "sudo -n firewall-cmd --permanent --list-rich-rules 2>&1")
        .await
        .map_err(|err| SecurityError::Other(format!("读取 firewalld rich rules 失败: {err}")))?;
    let mut blocked: Vec<FirewallRule> = Vec::new();
    let mut allowed: Vec<FirewallRule> = Vec::new();
    for line in out.split('\n') {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let source = firewalld_rule_source(line);
        if source.is_empty() {
            continue;
        }
        if line.ends_with("drop") {
            blocked.push(new_rule(&source, "block", "firewalld rich rule", true));
        } else if line.ends_with("accept") {
            allowed.push(new_rule(&source, "allow", "firewalld rich rule", true));
        }
    }

    // trusted 区域的 source 也视为放行（白名单）。
    if let Ok(out) = run(
        r,
        "sudo -n firewall-cmd --permanent --zone=trusted --list-sources 2>&1",
    )
    .await
    {
        for s in out.split_whitespace() {
            let addr = s.split('/').next().unwrap_or("");
            if !s.is_empty() && addr.parse::<IpAddr>().is_ok() {
                allowed.push(new_rule(s, "allow", "firewalld trusted zone", true));
            }
        }
    }
    sort_rules(&mut blocked);
    sort_rules(&mut allowed);
    Ok((dedupe(blocked), dedupe(allowed)))
}

/// 等价于 Go 的 `source address="([^"]+)"`。
fn firewalld_rule_source(line: &str) -> String {
    const MARKER: &str = "source address=\"";
    let Some(idx) = line.find(MARKER) else {
        return String::new();
    };
    let start = idx + MARKER.len();
    let rest = &line[start..];
    match rest.find('"') {
        Some(end) => rest[..end].to_string(),
        None => String::new(),
    }
}

fn firewalld_family(cidr: &str) -> &'static str {
    if cidr.contains(':') {
        "ipv6"
    } else {
        "ipv4"
    }
}

fn firewalld_block_rule(cidr: &str) -> String {
    format!(
        "rule family=\"{}\" source address=\"{cidr}\" drop",
        firewalld_family(cidr)
    )
}

fn firewalld_allow_rule(cidr: &str) -> String {
    format!(
        "rule family=\"{}\" source address=\"{cidr}\" accept",
        firewalld_family(cidr)
    )
}

// --- ufw ---

/// `ufw status numbered` 的一行。
struct UfwRule {
    from: String,
    comment: String,
}

fn skip_ws(b: &[u8], i: &mut usize) -> bool {
    let start = *i;
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) {
        *i += 1;
    }
    *i > start
}

/// 等价于 Go 正则：
/// `^\[\s*(\d+)\]\s+(\S+)\s+(DENY|ALLOW)(?:\s+IN)?\s+(\S+)(?:\s+#\s*(.+))?$`
fn parse_ufw_rule(line: &str) -> Option<UfwRule> {
    let b = line.as_bytes();
    let mut i = 0usize;
    if b.first() != Some(&b'[') {
        return None;
    }
    i += 1;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c) {
        i += 1;
    }
    let digits_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == digits_start || b.get(i) != Some(&b']') {
        return None;
    }
    i += 1;
    // \s+(\S+)  —— 组 2（端口 / Anywhere），调用方不使用。
    if !skip_ws(b, &mut i) {
        return None;
    }
    let tok_start = i;
    while i < b.len() && !b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i == tok_start {
        return None;
    }
    // \s+(DENY|ALLOW)
    if !skip_ws(b, &mut i) {
        return None;
    }
    if line[i..].starts_with("DENY") {
        i += 4;
    } else if line[i..].starts_with("ALLOW") {
        i += 5;
    } else {
        return None;
    }
    // (?:\s+IN)?\s+(\S+)
    if !skip_ws(b, &mut i) {
        return None;
    }
    let t0 = i;
    while i < b.len() && !b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i == t0 {
        return None;
    }
    let mut from = line[t0..i].to_string();
    let mut after = i;
    if from == "IN" {
        let mut k = i;
        if !skip_ws(b, &mut k) {
            return None;
        }
        let f0 = k;
        while k < b.len() && !b[k].is_ascii_whitespace() {
            k += 1;
        }
        if k == f0 {
            return None;
        }
        from = line[f0..k].to_string();
        after = k;
    }

    // (?:\s+#\s*(.+))?$
    let rest = &line[after..];
    let mut comment = String::new();
    if !rest.trim().is_empty() {
        let mut k = after;
        if !skip_ws(b, &mut k) || b.get(k) != Some(&b'#') {
            return None;
        }
        k += 1;
        while k < b.len() && b[k].is_ascii_whitespace() {
            k += 1;
        }
        if k >= b.len() {
            return None;
        }
        comment = line[k..].trim_end().to_string();
    }
    Some(UfwRule { from, comment })
}

async fn list_ufw_rules<R: Runner + ?Sized>(
    r: &R,
) -> Result<(Vec<FirewallRule>, Vec<FirewallRule>), SecurityError> {
    let out = run(r, "LC_ALL=C sudo -n ufw status numbered 2>&1")
        .await
        .map_err(|err| SecurityError::Other(format!("读取 ufw 规则失败: {err}")))?;
    let mut blocked: Vec<FirewallRule> = Vec::new();
    let mut allowed: Vec<FirewallRule> = Vec::new();
    for line in out.split('\n') {
        let line = line.trim();
        let Some(rule) = parse_ufw_rule(line) else {
            continue;
        };
        // 只管理带 GuardShell 注释的规则，避免误删用户自己的规则。
        if rule.comment.contains(COMMENT_BLOCK) {
            blocked.push(new_rule(
                &rule.from,
                "block",
                &format!("ufw {}", rule.comment),
                true,
            ));
        } else if rule.comment.contains(COMMENT_ALLOW) {
            allowed.push(new_rule(
                &rule.from,
                "allow",
                &format!("ufw {}", rule.comment),
                true,
            ));
        }
    }
    sort_rules(&mut blocked);
    sort_rules(&mut allowed);
    Ok((dedupe(blocked), dedupe(allowed)))
}

// --- iptables ---

struct IptRule {
    /// 即 `-D` 所需的规则序号。
    index: usize,
    line: String,
}

/// 解析 `iptables -S INPUT`。
async fn iptables_input_rules<R: Runner + ?Sized>(
    r: &R,
    v6: bool,
) -> Result<Vec<IptRule>, SecurityError> {
    let bin = if v6 { "ip6tables" } else { "iptables" };
    let out = run(r, &format!("sudo -n {bin} -w 5 -S INPUT 2>&1"))
        .await
        .map_err(|err| SecurityError::Other(format!("读取 {bin} INPUT 链失败: {err}")))?;
    let mut rules: Vec<IptRule> = Vec::new();
    let mut idx = 0usize;
    for line in out.split('\n') {
        let line = line.trim();
        if !line.starts_with("-A INPUT") {
            continue;
        }
        idx += 1;
        rules.push(IptRule {
            index: idx,
            line: line.to_string(),
        });
    }
    Ok(rules)
}

/// 等价于 Go 的 `-s\s+(\S+)`（最左匹配）。
fn ipt_source(line: &str) -> String {
    let b = line.as_bytes();
    let mut i = 0usize;
    while i + 1 < b.len() {
        if b[i] == b'-' && b[i + 1] == b's' {
            let mut j = i + 2;
            let before = j;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if j > before {
                let s = j;
                while j < b.len() && !b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j > s {
                    return line[s..j].to_string();
                }
            }
        }
        i += 1;
    }
    String::new()
}

async fn list_iptables_rules<R: Runner + ?Sized>(
    r: &R,
) -> Result<(Vec<FirewallRule>, Vec<FirewallRule>), SecurityError> {
    let mut blocked: Vec<FirewallRule> = Vec::new();
    let mut allowed: Vec<FirewallRule> = Vec::new();
    for v6 in [false, true] {
        if v6 && !ip6tables_available(r).await {
            continue;
        }
        let rules = match iptables_input_rules(r, v6).await {
            Ok(rules) => rules,
            Err(err) => {
                if v6 {
                    continue;
                }
                return Err(err);
            }
        };
        for rule in rules {
            let src = ipt_source(&rule.line);
            if src.is_empty() {
                continue;
            }
            let kind = if v6 { "ip6tables" } else { "iptables" };
            if rule.line.contains(COMMENT_BLOCK) && rule.line.ends_with("DROP") {
                blocked.push(new_rule(&src, "block", &format!("{kind} INPUT"), false));
            } else if rule.line.contains(COMMENT_ALLOW) && rule.line.ends_with("ACCEPT") {
                allowed.push(new_rule(&src, "allow", &format!("{kind} INPUT"), false));
            }
        }
    }
    sort_rules(&mut blocked);
    sort_rules(&mut allowed);
    Ok((dedupe(blocked), dedupe(allowed)))
}

fn new_rule(target: &str, action: &str, source: &str, permanent: bool) -> FirewallRule {
    let ip = target.split('/').next().unwrap_or("").to_string();
    FirewallRule {
        target: display_target(target),
        ip,
        action: action.to_string(),
        source: source.to_string(),
        permanent,
    }
}

fn display_target(cidr: &str) -> String {
    if cidr.ends_with("/32") || cidr.ends_with("/128") {
        return cidr.split('/').next().unwrap_or("").to_string();
    }
    cidr.to_string()
}

fn sort_rules(rules: &mut [FirewallRule]) {
    rules.sort_by(|a, b| a.target.cmp(&b.target));
}

fn dedupe(rules: Vec<FirewallRule>) -> Vec<FirewallRule> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<FirewallRule> = Vec::with_capacity(rules.len());
    for rule in rules {
        let key = format!("{}|{}", rule.action, rule.target);
        if seen.insert(key) {
            out.push(rule);
        }
    }
    out
}

// --- 公共校验 ---

async fn guard_against_self<R: Runner + ?Sized>(
    r: &R,
    t: &Target,
    force: bool,
) -> Result<(), SecurityError> {
    let sess = firewall_session_ip(r).await;
    if sess.is_empty() {
        return Ok(());
    }
    if target_contains(t, &sess) {
        if force {
            return Ok(());
        }
        return Err(SecurityError::Other(format!(
            "目标 {} 包含当前 SSH 会话来源 IP {sess}，操作会立即断开你的连接；如确认继续请勾选强制",
            t.display
        )));
    }
    Ok(())
}

async fn guard_whitelist_conflict<R: Runner + ?Sized>(
    r: &R,
    t: &Target,
    action: &str,
) -> Result<(), SecurityError> {
    let rules = match list_firewall_rules(r).await {
        Ok(rules) => rules,
        // 读不到规则时不做冲突判断，交给后端执行。
        Err(_) => return Ok(()),
    };
    if action == "block" {
        for rule in &rules.allowed {
            if let Ok(at) = parse_target(&rule.target) {
                if at.cidr == t.cidr || target_contains(&at, &t.host) {
                    return Err(SecurityError::Other(format!(
                        "{} 在白名单中，请先移除白名单再封禁",
                        t.display
                    )));
                }
            }
        }
    } else {
        for rule in &rules.blocked {
            if let Ok(at) = parse_target(&rule.target) {
                if at.cidr == t.cidr || target_contains(&at, &t.host) {
                    return Err(SecurityError::Other(format!(
                        "{} 在黑名单中，请先解除封禁再放行",
                        t.display
                    )));
                }
            }
        }
    }
    Ok(())
}

// --- 封禁 / 解封 ---

/// 按当前防火墙类型封禁 IP 或网段。
pub async fn block_ip<R: Runner + ?Sized>(
    r: &R,
    ip: &str,
    force: bool,
) -> Result<OpResult, SecurityError> {
    let t = parse_target(ip).map_err(SecurityError::Other)?;
    let kind = detect_kind(r).await?;
    guard_against_self(r, &t, force).await?;
    guard_whitelist_conflict(r, &t, "block").await?;

    let mut res = OpResult::new(format!("已封禁 {}（{kind}）", t.display));
    match kind {
        FirewallKind::Firewalld => {
            let rule = firewalld_block_rule(&t.cidr);
            run(
                r,
                &format!(
                    "sudo -n firewall-cmd --permanent --add-rich-rule={} 2>&1",
                    shell_quote(&rule)
                ),
            )
            .await
            .map_err(|err| SecurityError::Other(format!("firewalld 添加封禁规则失败: {err}")))?;
            if let Err(err) = run(r, "sudo -n firewall-cmd --reload 2>&1").await {
                let _ = run(
                    r,
                    &format!(
                        "sudo -n firewall-cmd --permanent --remove-rich-rule={}",
                        shell_quote(&rule)
                    ),
                )
                .await;
                return Err(SecurityError::Other(format!(
                    "firewalld reload 失败，已撤销规则: {err}"
                )));
            }
            res.add_step("已添加 firewalld rich rule（永久生效）");
        }
        FirewallKind::Ufw => {
            let primary = format!(
                "LC_ALL=C sudo -n ufw insert 1 deny from {} comment {} 2>&1",
                shell_quote(&t.cidr),
                shell_quote(COMMENT_BLOCK)
            );
            if let Err(err) = run(r, &primary).await {
                // 旧版 ufw 不支持 comment 参数时降级。
                let fallback = format!(
                    "LC_ALL=C sudo -n ufw insert 1 deny from {} 2>&1",
                    shell_quote(&t.cidr)
                );
                if let Err(inner) = run(r, &fallback).await {
                    let _ = inner;
                    return Err(SecurityError::Other(format!("ufw 添加封禁规则失败: {err}")));
                }
                res.add_warning("当前 ufw 版本不支持规则注释，封禁已生效但列表可能无法识别来源");
            }
            res.add_step("已在 ufw 顶部插入 deny 规则");
        }
        FirewallKind::Iptables => {
            iptables_add(r, &t, "block").await?;
            res.add_step("已向 INPUT 链插入 DROP 规则");
        }
        FirewallKind::None => {}
    }

    if let Ok(st) = list_firewall_rules(r).await {
        let found = st
            .blocked
            .iter()
            .any(|rule| rule.target == t.display || rule.target == t.cidr);
        if found {
            res.add_step("已确认规则出现在封禁列表中");
        } else {
            res.add_warning("规则已执行，但未在列表中检索到，请手动确认");
        }
    }

    let (persist, warnings) = persist_firewall(r, kind).await;
    res.add_step(format!("持久化: {persist}"));
    for w in warnings {
        res.add_warning(w);
    }
    Ok(res)
}

/// 解除对 IP 或网段的封禁。
pub async fn unblock_ip<R: Runner + ?Sized>(r: &R, ip: &str) -> Result<OpResult, SecurityError> {
    let t = parse_target(ip).map_err(SecurityError::Other)?;
    let kind = detect_kind(r).await?;
    let mut res = OpResult::new(format!("已解除对 {} 的封禁（{kind}）", t.display));
    match kind {
        FirewallKind::Firewalld => {
            let rule = firewalld_block_rule(&t.cidr);
            run(
                r,
                &format!(
                    "sudo -n firewall-cmd --permanent --remove-rich-rule={} 2>&1",
                    shell_quote(&rule)
                ),
            )
            .await
            .map_err(|err| SecurityError::Other(format!("firewalld 移除封禁规则失败: {err}")))?;
            if let Err(err) = run(r, "sudo -n firewall-cmd --reload 2>&1").await {
                return Err(SecurityError::Other(format!(
                    "firewalld reload 失败: {err}"
                )));
            }
            res.add_step("已移除 firewalld rich rule");
        }
        FirewallKind::Ufw => {
            run(
                r,
                &format!(
                    "LC_ALL=C sudo -n ufw --force delete deny from {} 2>&1",
                    shell_quote(&t.cidr)
                ),
            )
            .await
            .map_err(|err| SecurityError::Other(format!("ufw 删除封禁规则失败: {err}")))?;
            res.add_step("已删除 ufw deny 规则");
        }
        FirewallKind::Iptables => {
            iptables_delete(r, &t, "block").await?;
            res.add_step("已从 INPUT 链删除 DROP 规则");
        }
        FirewallKind::None => {}
    }
    let (persist, warnings) = persist_firewall(r, kind).await;
    res.add_step(format!("持久化: {persist}"));
    for w in warnings {
        res.add_warning(w);
    }
    Ok(res)
}

/// 将 IP 或网段加入白名单（放行）。
pub async fn allow_ip<R: Runner + ?Sized>(r: &R, ip: &str) -> Result<OpResult, SecurityError> {
    let t = parse_target(ip).map_err(SecurityError::Other)?;
    let kind = detect_kind(r).await?;
    guard_whitelist_conflict(r, &t, "allow").await?;
    let mut res = OpResult::new(format!("已放行 {}（{kind}）", t.display));
    match kind {
        FirewallKind::Firewalld => {
            // 使用 trusted 区域，能绕过默认 zone 的 drop 规则。
            run(
                r,
                &format!(
                    "sudo -n firewall-cmd --permanent --zone=trusted --add-source={} 2>&1",
                    shell_quote(&t.cidr)
                ),
            )
            .await
            .map_err(|err| SecurityError::Other(format!("firewalld 添加白名单失败: {err}")))?;
            if let Err(err) = run(r, "sudo -n firewall-cmd --reload 2>&1").await {
                let _ = run(
                    r,
                    &format!(
                        "sudo -n firewall-cmd --permanent --zone=trusted --remove-source={}",
                        shell_quote(&t.cidr)
                    ),
                )
                .await;
                return Err(SecurityError::Other(format!(
                    "firewalld reload 失败，已撤销: {err}"
                )));
            }
            res.add_step("已将来源加入 firewalld trusted 区域");
        }
        FirewallKind::Ufw => {
            let primary = format!(
                "LC_ALL=C sudo -n ufw insert 1 allow from {} comment {} 2>&1",
                shell_quote(&t.cidr),
                shell_quote(COMMENT_ALLOW)
            );
            if let Err(err) = run(r, &primary).await {
                let fallback = format!(
                    "LC_ALL=C sudo -n ufw insert 1 allow from {} 2>&1",
                    shell_quote(&t.cidr)
                );
                if let Err(inner) = run(r, &fallback).await {
                    let _ = inner;
                    return Err(SecurityError::Other(format!("ufw 添加放行规则失败: {err}")));
                }
                res.add_warning("当前 ufw 版本不支持规则注释");
            }
            res.add_step("已在 ufw 顶部插入 allow 规则");
        }
        FirewallKind::Iptables => {
            iptables_add(r, &t, "allow").await?;
            res.add_step("已向 INPUT 链插入 ACCEPT 规则");
        }
        FirewallKind::None => {}
    }
    let (persist, warnings) = persist_firewall(r, kind).await;
    res.add_step(format!("持久化: {persist}"));
    for w in warnings {
        res.add_warning(w);
    }
    Ok(res)
}

/// 将 IP 或网段移出白名单。
pub async fn disallow_ip<R: Runner + ?Sized>(r: &R, ip: &str) -> Result<OpResult, SecurityError> {
    let t = parse_target(ip).map_err(SecurityError::Other)?;
    let kind = detect_kind(r).await?;
    let mut res = OpResult::new(format!("已取消放行 {}（{kind}）", t.display));
    match kind {
        FirewallKind::Firewalld => {
            run(
                r,
                &format!(
                    "sudo -n firewall-cmd --permanent --zone=trusted --remove-source={} 2>&1",
                    shell_quote(&t.cidr)
                ),
            )
            .await
            .map_err(|err| SecurityError::Other(format!("firewalld 移除白名单失败: {err}")))?;
            if let Err(err) = run(r, "sudo -n firewall-cmd --reload 2>&1").await {
                return Err(SecurityError::Other(format!(
                    "firewalld reload 失败: {err}"
                )));
            }
        }
        FirewallKind::Ufw => {
            run(
                r,
                &format!(
                    "LC_ALL=C sudo -n ufw --force delete allow from {} 2>&1",
                    shell_quote(&t.cidr)
                ),
            )
            .await
            .map_err(|err| SecurityError::Other(format!("ufw 删除放行规则失败: {err}")))?;
        }
        FirewallKind::Iptables => {
            iptables_delete(r, &t, "allow").await?;
        }
        FirewallKind::None => {}
    }
    let (persist, warnings) = persist_firewall(r, kind).await;
    res.add_step(format!("持久化: {persist}"));
    for w in warnings {
        res.add_warning(w);
    }
    Ok(res)
}

// --- iptables 具体操作 ---

async fn iptables_add<R: Runner + ?Sized>(
    r: &R,
    t: &Target,
    action: &str,
) -> Result<(), SecurityError> {
    let mut comment = COMMENT_BLOCK;
    let mut target = "DROP";
    if action == "allow" {
        comment = COMMENT_ALLOW;
        target = "ACCEPT";
    }
    let bins: [&str; 1] = ["iptables"];
    let v6 = t.cidr.contains(':');
    if v6 && !ip6tables_available(r).await {
        return Err(SecurityError::Other(
            "目标为 IPv6，但远端没有可用的 ip6tables".into(),
        ));
    }
    let bins: &[&str] = if v6 { &["ip6tables"] } else { &bins };
    for bin in bins {
        let cmd = format!(
            "sudo -n {bin} -w 5 -I INPUT 1 -s {} -m comment --comment {} -j {target}",
            shell_quote(&t.cidr),
            shell_quote(comment)
        );
        run(r, &cmd)
            .await
            .map_err(|err| SecurityError::Other(format!("{bin} 添加规则失败: {err}")))?;
    }
    Ok(())
}

async fn iptables_delete<R: Runner + ?Sized>(
    r: &R,
    t: &Target,
    action: &str,
) -> Result<(), SecurityError> {
    let comment = if action == "allow" {
        COMMENT_ALLOW
    } else {
        COMMENT_BLOCK
    };
    let v6 = t.cidr.contains(':');
    if v6 && !ip6tables_available(r).await {
        return Err(SecurityError::Other(
            "目标为 IPv6，但远端没有可用的 ip6tables".into(),
        ));
    }
    let bins: &[&str] = if v6 { &["ip6tables"] } else { &["iptables"] };
    for bin in bins {
        let rules = iptables_input_rules(r, *bin == "ip6tables").await?;
        // 从后往前按序号删除，避免序号位移。
        let mut to_delete: Vec<usize> = rules
            .iter()
            .filter(|rule| rule.line.contains(comment) && rule.line.contains(&t.cidr))
            .map(|rule| rule.index)
            .collect();
        to_delete.sort_unstable_by(|a, b| b.cmp(a));
        for idx in to_delete {
            run(r, &format!("sudo -n {bin} -w 5 -D INPUT {idx}"))
                .await
                .map_err(|err| {
                    SecurityError::Other(format!("{bin} 删除第 {idx} 条规则失败: {err}"))
                })?;
        }
    }
    Ok(())
}

// --- 持久化 ---

async fn persist_firewall<R: Runner + ?Sized>(r: &R, kind: FirewallKind) -> (String, Vec<String>) {
    let mut warnings: Vec<String> = Vec::new();
    match kind {
        FirewallKind::Firewalld => ("firewalld --permanent 已写入磁盘".to_string(), warnings),
        FirewallKind::Ufw => ("ufw 规则已写入 /etc/ufw".to_string(), warnings),
        FirewallKind::Iptables => {
            if command_exists(r, "netfilter-persistent").await {
                if let Err(err) = run(r, "sudo -n netfilter-persistent save 2>&1").await {
                    warnings.push(format!(
                        "netfilter-persistent save 失败，规则重启后可能丢失: {err}"
                    ));
                }
                return ("netfilter-persistent save".to_string(), warnings);
            }
            if remote_file_exists(r, "/etc/iptables").await.0 {
                let mut script = "iptables-save > /etc/iptables/rules.v4".to_string();
                if ip6tables_available(r).await {
                    script.push_str("; ip6tables-save > /etc/iptables/rules.v6");
                }
                if let Err(err) = run(r, &sudo_sh(&script)).await {
                    warnings.push(format!(
                        "保存到 /etc/iptables 失败，规则重启后可能丢失: {err}"
                    ));
                }
                return ("/etc/iptables/rules.v4".to_string(), warnings);
            }
            if remote_file_exists(r, "/etc/sysconfig/iptables").await.0 {
                let script = if command_exists(r, "service").await {
                    "service iptables save".to_string()
                } else {
                    "iptables-save > /etc/sysconfig/iptables".to_string()
                };
                if let Err(err) = run(r, &sudo_sh(&script)).await {
                    warnings.push(format!("保存到 /etc/sysconfig/iptables 失败: {err}"));
                }
                return ("/etc/sysconfig/iptables".to_string(), warnings);
            }
            if command_exists(r, "iptables-save").await {
                warnings.push(
                    "未找到 netfilter-persistent 或 /etc/iptables，当前规则不会在重启后保留；可安装 iptables-persistent 后重试"
                        .to_string(),
                );
                return ("未持久化（仅当前运行期生效）".to_string(), warnings);
            }
            warnings.push("远端缺少 iptables-save，规则无法持久化".to_string());
            ("未持久化".to_string(), warnings)
        }
        FirewallKind::None => ("无需持久化".to_string(), warnings),
    }
}

/// 安装 iptables 持久化组件并保存当前规则。
pub async fn persist_iptables<R: Runner + ?Sized>(r: &R) -> Result<OpResult, SecurityError> {
    let kind = detect_kind(r).await?;
    if kind != FirewallKind::Iptables {
        return Ok(OpResult::new("当前防火墙不是 iptables，无需安装持久化"));
    }
    let (_, ready) = persist_hint(kind, r).await;
    let mut res = OpResult::new("");
    if !ready {
        if command_exists(r, "apt-get").await {
            res.add_step("使用 apt-get 安装 iptables-persistent");
            if let Err(err) = run(
                r,
                "sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y iptables-persistent 2>&1",
            )
            .await
            {
                let text = err.to_string();
                if text.contains("Unable to locate")
                    || text.contains("404")
                    || text.contains("has no installation candidate")
                {
                    res.add_warning("软件源索引可能过期，已执行 apt-get update 后重试");
                    run(r, "sudo -n apt-get update 2>&1").await?;
                    run(
                        r,
                        "sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y iptables-persistent 2>&1",
                    )
                    .await?;
                } else {
                    return Err(err);
                }
            }
        } else if command_exists(r, "dnf").await {
            res.add_step("使用 dnf 安装 iptables-services");
            run(r, "sudo -n dnf install -y iptables-services 2>&1").await?;
        } else if command_exists(r, "yum").await {
            res.add_step("使用 yum 安装 iptables-services");
            run(r, "sudo -n yum install -y iptables-services 2>&1").await?;
        } else {
            return Err(SecurityError::Other(
                "未找到 apt-get / dnf / yum，无法自动安装 iptables 持久化组件；请手动安装 iptables-persistent 或 netfilter-persistent".into(),
            ));
        }
        let (_, now_ready) = persist_hint(kind, r).await;
        if !now_ready {
            return Err(SecurityError::Other(
                "安装命令已结束，但仍未找到 netfilter-persistent、/etc/iptables 或 /etc/sysconfig/iptables".into(),
            ));
        }
        res.add_step("持久化组件安装完成");
    }
    let (hint, warnings) = persist_firewall(r, kind).await;
    res.steps.push(hint);
    res.warnings.extend(warnings);
    res.message = "iptables 规则已持久化".to_string();
    Ok(res)
}

/// 尽量在当前生效的防火墙上放行 TCP 端口（用于 SSH 端口变更）。
///
/// 失败时返回错误，由调用方决定是否继续；不会隐式安装防火墙。
pub async fn open_firewall_port<R: Runner + ?Sized>(
    r: &R,
    port: u16,
) -> Result<OpResult, SecurityError> {
    validate_port(port).map_err(SecurityError::Other)?;
    let st = detect_firewall(r).await?;
    if !st.active {
        return Err(SecurityError::Other("未检测到正在运行的防火墙".into()));
    }
    let mut res = OpResult::new(format!("已在 {} 放行 TCP {port}", st.kind));
    match st.kind {
        FirewallKind::Firewalld => {
            let port_spec = format!("{port}/tcp");
            let cmd = format!(
                "sh -c 'firewall-cmd --add-port={port_spec} && firewall-cmd --permanent --add-port={port_spec}'"
            );
            run(r, &sudo_sh(&cmd))
                .await
                .map_err(|err| SecurityError::Other(format!("firewalld 放行端口失败: {err}")))?;
            res.add_step(format!("firewall-cmd 已放行 {port_spec}（运行期 + 永久）"));
        }
        FirewallKind::Ufw => {
            let rule = format!("{port}/tcp");
            run(r, &format!("sudo -n ufw allow {rule} 2>&1"))
                .await
                .map_err(|err| SecurityError::Other(format!("ufw 放行端口失败: {err}")))?;
            res.add_step(format!("ufw 已放行 {rule}"));
        }
        FirewallKind::Iptables => {
            let rule = format!("-p tcp --dport {port} -j ACCEPT");
            let cmd = format!(
                "sh -c 'iptables -w 5 -C INPUT {rule} 2>/dev/null || iptables -w 5 -I INPUT 1 {rule}'"
            );
            run(r, &sudo_sh(&cmd))
                .await
                .map_err(|err| SecurityError::Other(format!("iptables 放行端口失败: {err}")))?;
            res.add_step("iptables 已在 INPUT 链首部插入放行规则");
            let (msg, warns) = persist_firewall(r, FirewallKind::Iptables).await;
            res.add_warning(format!("iptables 放行规则持久化：{msg}"));
            for w in warns {
                res.add_warning(w);
            }
        }
        FirewallKind::None => {
            return Err(SecurityError::Other(
                "未检测到受支持的防火墙（firewalld/ufw/iptables）".into(),
            ));
        }
    }
    Ok(res)
}

// `firewalld_allow_rule` 目前仅在需要显式 accept 规则的场景使用，保留以对齐 Go。
#[allow(dead_code)]
fn unused_allow_rule(cidr: &str) -> String {
    firewalld_allow_rule(cidr)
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

        #[allow(dead_code)]
        fn commands(&self) -> Vec<String> {
            self.commands.lock().expect("commands lock").clone()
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
    fn new_rule_matches_go() {
        let r = new_rule("1.2.3.4/32", "block", "firewalld", true);
        assert_eq!(r.target, "1.2.3.4");
        assert_eq!(r.ip, "1.2.3.4");
        assert_eq!(r.action, "block");
        assert_eq!(r.source, "firewalld");
        assert!(r.permanent);

        let r = new_rule("10.0.0.0/8", "allow", "iptables", false);
        assert_eq!(r.target, "10.0.0.0/8");
        assert_eq!(r.ip, "10.0.0.0");
        assert!(!r.permanent);
    }

    #[test]
    fn parses_firewalld_rich_rules() {
        let line = r#"rule family="ipv4" source address="1.2.3.4/32" drop"#;
        assert_eq!(firewalld_rule_source(line), "1.2.3.4/32");
        assert!(line.ends_with("drop"));
        assert_eq!(
            firewalld_block_rule("1.2.3.4/32"),
            r#"rule family="ipv4" source address="1.2.3.4/32" drop"#
        );
        assert_eq!(firewalld_family("2001:db8::/32"), "ipv6");
        assert_eq!(firewalld_family("1.2.3.4/32"), "ipv4");
        assert_eq!(firewalld_rule_source("no address here"), "");
    }

    #[test]
    fn parses_ufw_numbered_rules() {
        let line = "[ 1] Anywhere                   DENY IN     1.2.3.4";
        let rule = parse_ufw_rule(line).expect("应解析成功");
        assert_eq!(rule.from, "1.2.3.4");
        assert_eq!(rule.comment, "");

        let line = "[ 2] 22/tcp                     ALLOW IN    Anywhere                   # GuardShell:allow";
        let rule = parse_ufw_rule(line).expect("应解析成功");
        assert_eq!(rule.from, "Anywhere");
        assert!(rule.comment.contains(COMMENT_ALLOW));

        assert!(parse_ufw_rule("Status: active").is_none());
        assert!(parse_ufw_rule("").is_none());
        assert!(parse_ufw_rule("[ 1] 22/tcp LIMIT IN Anywhere").is_none());
    }

    #[test]
    fn parses_iptables_source() {
        let line = "-A INPUT -s 1.2.3.4/32 -m comment --comment \"GuardShell:block\" -j DROP";
        assert_eq!(ipt_source(line), "1.2.3.4/32");
        assert_eq!(ipt_source("-A INPUT -j ACCEPT"), "");
        // 不能把 --source 之类误当成 -s。
        assert_eq!(ipt_source("-A INPUT --source-x 1.2.3.4"), "");
    }

    #[test]
    fn sorts_and_dedupes_rules() {
        let mut rules = vec![
            new_rule("2.2.2.2/32", "block", "x", true),
            new_rule("1.1.1.1/32", "block", "x", true),
            new_rule("2.2.2.2/32", "block", "y", true),
        ];
        sort_rules(&mut rules);
        let out = dedupe(rules);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].target, "1.1.1.1");
        assert_eq!(out[1].target, "2.2.2.2");
    }

    #[test]
    fn cidr_containment() {
        let t = parse_target("10.0.0.0/8").expect("parse");
        assert!(target_contains(&t, "10.1.2.3"));
        assert!(!target_contains(&t, "11.0.0.1"));
        let t = parse_target("2001:db8::/32").expect("parse");
        assert!(target_contains(&t, "2001:db8::1"));
        assert!(!target_contains(&t, "2001:db9::1"));
    }

    #[tokio::test]
    async fn self_lock_is_refused_without_force() {
        let fake = FakeRunner::new();
        // `echo "$SSH_CONNECTION"` -> 客户端 IP 1.2.3.4
        fake.push_ok("1.2.3.4 55555 10.0.0.1 22");
        let t = parse_target("1.2.3.4").expect("parse");
        let err = guard_against_self(&fake, &t, false)
            .await
            .expect_err("应拒绝封禁当前会话 IP");
        assert!(
            err.to_string().contains("当前 SSH 会话来源 IP 1.2.3.4"),
            "{err}"
        );

        // 强制模式放行。
        let fake = FakeRunner::new();
        fake.push_ok("1.2.3.4 55555 10.0.0.1 22");
        guard_against_self(&fake, &t, true)
            .await
            .expect("强制模式应放行");
    }

    #[tokio::test]
    async fn self_lock_ignores_unrelated_ip() {
        let fake = FakeRunner::new();
        fake.push_ok("1.2.3.4 55555 10.0.0.1 22");
        let t = parse_target("9.9.9.9").expect("parse");
        guard_against_self(&fake, &t, false)
            .await
            .expect("无关 IP 不应拦截");
    }

    #[tokio::test]
    async fn block_without_firewall_reports_error() {
        let fake = FakeRunner::new();
        fake.push_err("", 1); // command -v firewall-cmd
        fake.push_err("", 1); // command -v ufw
        fake.push_err("", 1); // command -v iptables
        let err = block_ip(&fake, "1.2.3.4", false)
            .await
            .expect_err("无防火墙应报错");
        assert!(err.to_string().contains("未检测到可用的防火墙"), "{err}");
    }
}
