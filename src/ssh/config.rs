use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// SSH 连接参数。密码/私钥口令只在内存中使用，不写入磁盘。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ConnectConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub key_path: String,
    /// 直接粘贴的私钥文本（优先于 key_path）。
    #[serde(default)]
    pub key_text: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default)]
    pub trust_new_host_key: bool,
}

impl ConnectConfig {
    pub fn label(&self) -> String {
        let name = self.name.trim();
        if name.is_empty() {
            self.host.trim().to_string()
        } else {
            name.to_string()
        }
    }

    /// 形如 `root@192.0.2.10:22`，用于展示与审计。
    pub fn target(&self) -> String {
        format!("{}@{}:{}", self.user.trim(), self.host.trim(), self.port)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.host.trim().is_empty() || self.user.trim().is_empty() {
            return Err("请填写主机与用户名".into());
        }
        if self.port == 0 {
            return Err("端口必须是 1-65535 之间的整数".into());
        }
        if self.host.contains([
            ' ', '\t', '\r', '\n', '\'', '"', '`', '$', ';', '&', '|', '<', '>',
        ]) {
            return Err("主机名包含非法字符".into());
        }
        if self.user.contains([
            ' ', '\t', '\r', '\n', '\'', '"', '`', '$', ';', '&', '|', '<', '>', '/',
        ]) {
            return Err("用户名包含非法字符".into());
        }
        Ok(())
    }

    /// 连接缓存键：不包含明文密码，用摘要代替。
    pub fn cache_key(&self, known_hosts_path: &str) -> String {
        let mut hasher = Sha256::new();
        for part in [
            normalize_host(&self.host),
            self.port.to_string(),
            self.user.trim().to_string(),
            self.key_path.trim().to_string(),
            known_hosts_path.to_string(),
        ] {
            hasher.update(part.as_bytes());
            hasher.update([0u8]);
        }
        hasher.update(sha256_hex(self.password.as_bytes()).as_bytes());
        hasher.update([0u8]);
        hasher.update(sha256_hex(self.key_text.as_bytes()).as_bytes());
        hex::encode(hasher.finalize())
    }
}

pub fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_lowercase()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// 规范化路径中的 `~`（仅支持 `~/` 与单独的 `~`）。
pub fn expand_tilde(path: &str) -> String {
    let path = path.trim();
    if path == "~" {
        return dirs::home_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| path.to_string());
    }
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest).to_string_lossy().to_string();
        }
    }
    path.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_falls_back_to_host() {
        let cfg = ConnectConfig {
            host: "192.0.2.1".into(),
            user: "root".into(),
            port: 22,
            ..Default::default()
        };
        assert_eq!(cfg.label(), "192.0.2.1");
        assert_eq!(cfg.target(), "root@192.0.2.1:22");
    }

    #[test]
    fn cache_key_has_no_plaintext_password() {
        let cfg = ConnectConfig {
            host: "h".into(),
            user: "u".into(),
            port: 22,
            password: "s3cret-password".into(),
            ..Default::default()
        };
        let key = cfg.cache_key("/tmp/known_hosts");
        assert!(!key.contains("s3cret"));
    }
}
