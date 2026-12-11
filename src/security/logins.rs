//! SSH 登录日志：成功/失败事件（对应 SSH 管理中的“SSH登录日志”）。

use super::runner::{shell_quote, CommandError, Runner, SecurityError};

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginEvent {
    pub time: String,
    pub success: bool,
    pub user: String,
    pub ip: String,
    pub method: String,
}

const SCRIPT: &str = r#"out=$(sudo -n journalctl -u ssh -u sshd -n 400 --no-pager -o short-iso 2>/dev/null)
if [ -z "$out" ] || [ "$out" = "-- No entries --" ]; then out=$(journalctl -u ssh -u sshd -n 400 --no-pager -o short-iso 2>/dev/null); fi
if [ -z "$out" ] || [ "$out" = "-- No entries --" ]; then out=$(sudo -n tail -n 400 /var/log/auth.log 2>/dev/null); fi
printf '%s\n' "$out""#;

pub async fn login_events<R: Runner + ?Sized>(r: &R) -> Result<Vec<LoginEvent>, SecurityError> {
    let out = r
        .run(&format!("sh -c {}", shell_quote(SCRIPT)))
        .await
        .map_err(|err| {
            SecurityError::Command(
                CommandError::new("读取 SSH 登录日志", err.output(), err.to_string())
                    .with_status(err.status().map(|s| s as i32)),
            )
        })?;
    let mut events: Vec<LoginEvent> = out.lines().filter_map(parse_line).collect();
    events.reverse();
    events.truncate(100);
    Ok(events)
}

fn parse_line(line: &str) -> Option<LoginEvent> {
    let pos = line.find("sshd[")?;
    let message = line[pos..].split_once("]: ").map(|(_, m)| m).unwrap_or("");
    let (success, method) = if let Some(idx) = message.find("Accepted ") {
        (
            true,
            message[idx + 9..].split_whitespace().next().unwrap_or(""),
        )
    } else if message.contains("Failed ") {
        (false, "")
    } else {
        return None;
    };
    let user = between(message, " for ", " from ")?;
    let user = user.trim_start_matches("invalid user ").to_string();
    let ip = between(message, " from ", " port ")?;
    let time = line
        .split_whitespace()
        .next()
        .unwrap_or("")
        .replace('T', " ");
    Some(LoginEvent {
        time,
        success,
        user,
        ip: ip.to_string(),
        method: method.to_string(),
    })
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = text.find(start)? + start.len();
    let rest = &text[from..];
    let to = rest.find(end)?;
    Some(&rest[..to])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_accepted() {
        let line = "2026-12-12T10:00:00+0800 host sshd[123]: Accepted publickey for alice from 203.0.113.5 port 5555 ssh2: ED25519 SHA256:abc";
        let e = parse_line(line).unwrap();
        assert!(e.success);
        assert_eq!(e.user, "alice");
        assert_eq!(e.ip, "203.0.113.5");
        assert_eq!(e.method, "publickey");
        assert_eq!(e.time, "2026-12-12 10:00:00+0800");
    }

    #[test]
    fn parses_failed_invalid_user() {
        let line = "Dec 12 10:00:00 host sshd[9]: Failed password for invalid user bob from 198.51.100.7 port 2222 ssh2";
        let e = parse_line(line).unwrap();
        assert!(!e.success);
        assert_eq!(e.user, "bob");
        assert_eq!(e.ip, "198.51.100.7");
    }

    #[test]
    fn ignores_other_lines() {
        assert!(parse_line("Accepted password for x from 1.1.1.1 port 1 ssh2").is_none());
        assert!(parse_line("host sshd[1]: Server listening on 0.0.0.0 port 22.").is_none());
    }
}
