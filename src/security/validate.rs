//! 输入校验：所有进入 shell 命令的值必须先通过这里。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// 单 IP 的规范字符串（网段时为网络地址）。
    pub host: String,
    /// 总是带前缀长度，便于 iptables / firewalld 使用。
    pub cidr: String,
    /// 保留用户语义：单 IP 不带 /32，网段带前缀。
    pub display: String,
    pub ipv6: bool,
    pub range: bool,
}

impl Target {
    pub fn for_iptables(&self) -> &str {
        &self.cidr
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.display)
    }
}

pub fn validate_port(port: u16) -> Result<(), String> {
    if port == 0 {
        return Err(format!("端口必须在 1-65535 之间，当前为 {port}"));
    }
    Ok(())
}

/// 严格解析 IPv4/IPv6 地址或 CIDR 网段。
pub fn parse_target(raw: &str) -> Result<Target, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("IP 地址不能为空".into());
    }
    if s.chars().count() > 64 {
        return Err("IP 地址过长".into());
    }
    if s.chars()
        .any(|c| " \t\r\n'\"`$;&|<>(){}[]*?!\\".contains(c))
    {
        return Err(format!("IP 地址包含非法字符: {raw:?}"));
    }

    if let Some((addr, prefix)) = s.split_once('/') {
        let ip: IpAddr = addr.parse().map_err(|_| format!("无效的 CIDR 网段: {s}"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("无效的 CIDR 网段: {s}"))?;
        if prefix > max {
            return Err(format!("无效的 CIDR 网段: {s}"));
        }
        let network = network_addr(ip, prefix);
        let display = format!("{network}/{prefix}");
        return Ok(Target {
            host: ip.to_string(),
            cidr: display.clone(),
            display,
            ipv6: ip.is_ipv6(),
            range: true,
        });
    }

    let ip: IpAddr = s.parse().map_err(|_| format!("无效的 IP 地址: {s}"))?;
    let canonical = ip.to_string();
    Ok(Target {
        host: canonical.clone(),
        cidr: if ip.is_ipv4() {
            format!("{canonical}/32")
        } else {
            format!("{canonical}/128")
        },
        display: canonical,
        ipv6: ip.is_ipv6(),
        range: false,
    })
}

fn network_addr(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

pub fn validate_ip(raw: &str) -> Result<(), String> {
    let target = parse_target(raw)?;
    if target.range {
        return Err(format!("此处需要单个 IP，而不是网段: {raw}"));
    }
    Ok(())
}

pub fn validate_jail(jail: &str) -> Result<(), String> {
    let valid = !jail.is_empty()
        && jail.chars().count() <= 64
        && jail
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if !valid {
        return Err(format!("非法的 jail 名称: {jail:?}"));
    }
    Ok(())
}

pub fn validate_fail2ban_param(param: &str) -> Result<(), String> {
    match param {
        "maxretry" | "bantime" | "findtime" => Ok(()),
        _ => Err(format!(
            "不支持的 fail2ban 参数: {param:?}（仅支持 maxretry / bantime / findtime）"
        )),
    }
}

pub fn validate_fail2ban_value(param: &str, value: &str) -> Result<(), String> {
    let value = value.trim();
    validate_fail2ban_param(param)?;
    match param {
        "maxretry" => {
            let numeric =
                !value.is_empty() && value.len() <= 6 && value.chars().all(|c| c.is_ascii_digit());
            let n: i64 = if numeric {
                value.parse().unwrap_or(0)
            } else {
                0
            };
            if !numeric || !(1..=100000).contains(&n) {
                return Err(format!(
                    "maxretry 必须是 1-100000 之间的整数，当前为 {value:?}"
                ));
            }
        }
        _ => {
            let ok = value == "-1" || is_time_value(value);
            if !ok {
                return Err(format!(
                    "{param} 必须是整数秒或带单位的时间（如 600、10m、1h、-1），当前为 {value:?}"
                ));
            }
        }
    }
    Ok(())
}

fn is_time_value(value: &str) -> bool {
    let digits = value
        .strip_suffix(['s', 'm', 'h', 'd', 'w'])
        .unwrap_or(value);
    !digits.is_empty() && digits.len() <= 9 && digits.chars().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets() {
        let t = parse_target("203.0.113.9").unwrap();
        assert_eq!(t.display, "203.0.113.9");
        assert_eq!(t.for_iptables(), "203.0.113.9/32");
        assert!(!t.range);

        let t = parse_target("10.1.2.3/8").unwrap();
        assert_eq!(t.display, "10.0.0.0/8");
        assert!(t.range);

        let t = parse_target("2001:db8::1").unwrap();
        assert_eq!(t.for_iptables(), "2001:db8::1/128");
        assert!(t.ipv6);
    }

    #[test]
    fn rejects_injection() {
        assert!(parse_target("1.2.3.4; rm -rf /").is_err());
        assert!(parse_target("1.2.3.4/33").is_err());
        assert!(parse_target("").is_err());
    }

    #[test]
    fn jail_and_values() {
        assert!(validate_jail("sshd").is_ok());
        assert!(validate_jail("bad/jail").is_err());
        assert!(validate_fail2ban_value("maxretry", "5").is_ok());
        assert!(validate_fail2ban_value("maxretry", "0").is_err());
        assert!(validate_fail2ban_value("bantime", "1h").is_ok());
        assert!(validate_fail2ban_value("bantime", "-1").is_ok());
        assert!(validate_fail2ban_value("bantime", "1x").is_err());
    }
}
