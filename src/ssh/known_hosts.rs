//! 独立的 TOFU known_hosts 存储。
//!
//! 只处理明文主机行（OpenSSH 默认格式），支持逗号分隔的主机模式与
//! `@revoked` 标记；不处理 `|1|` 哈希主机名（无法在不读取 HMAC 密钥时匹配）。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine;
use sha2::{Digest, Sha256};

use super::config::normalize_host;

static FILE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKeyEntry {
    pub key_type: String,
    pub key_base64: String,
    pub fingerprint: String,
    pub revoked: bool,
}

impl HostKeyEntry {
    pub fn openssh_line(&self) -> String {
        format!("{} {}", self.key_type, self.key_base64)
    }
}

/// 默认 known_hosts 路径：`~/.ssh/known_hosts`。
pub fn default_path() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".ssh")
        .join("known_hosts")
}

/// 计算 OpenSSH 风格的 SHA256 指纹：`SHA256:` + base64(sha256(blob))（无填充）。
pub fn fingerprint_of_blob(key_base64: &str) -> Option<String> {
    let blob = base64::engine::general_purpose::STANDARD
        .decode(key_base64.trim())
        .ok()?;
    let digest = Sha256::digest(&blob);
    let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
    Some(format!("SHA256:{encoded}"))
}

/// 从 `algo base64 [comment]` 形式的公钥文本构造条目。
pub fn entry_from_openssh(openssh: &str) -> Option<HostKeyEntry> {
    let mut parts = openssh.split_whitespace();
    let key_type = parts.next()?.to_string();
    let key_base64 = parts.next()?.to_string();
    let fingerprint = fingerprint_of_blob(&key_base64)?;
    Some(HostKeyEntry {
        key_type,
        key_base64,
        fingerprint,
        revoked: false,
    })
}

fn host_matches(pattern: &str, host: &str) -> bool {
    // 简单 glob：* 与 ?。OpenSSH 还支持字符集与否定模式，这里覆盖常见用法。
    // `[host]:port` 形式按主机部分匹配（与旧实现保持一致）。
    let lowered = pattern.to_lowercase();
    let pattern = strip_bracketed_port(&lowered);
    let host = host.to_lowercase();
    fn inner(p: &[u8], h: &[u8]) -> bool {
        match p.first() {
            None => h.is_empty(),
            Some(b'*') => {
                if inner(&p[1..], h) {
                    return true;
                }
                !h.is_empty() && inner(p, &h[1..])
            }
            Some(b'?') => !h.is_empty() && inner(&p[1..], &h[1..]),
            Some(c) => !h.is_empty() && *c == h[0] && inner(&p[1..], &h[1..]),
        }
    }
    inner(pattern.as_bytes(), host.as_bytes())
}

fn strip_bracketed_port(pattern: &str) -> &str {
    if pattern.starts_with('[') {
        if let Some(idx) = pattern.find("]:") {
            return &pattern[1..idx];
        }
    }
    pattern
}

/// 在 known_hosts 中查找主机对应的条目。后出现的条目优先（与 OpenSSH 一致）。
pub fn lookup(path: &Path, host: &str) -> Option<HostKeyEntry> {
    let content = fs::read_to_string(path).ok()?;
    let host = normalize_host(host);
    let mut found = None;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let mut first = fields.next()?;
        let mut revoked = false;
        if first == "@revoked" {
            revoked = true;
            first = fields.next()?;
        } else if first.starts_with('@') {
            // @cert-authority 等条目不是普通主机密钥。
            continue;
        }
        if first.starts_with("|1|") {
            continue;
        }
        let key_type = match fields.next() {
            Some(v) => v,
            None => continue,
        };
        let key_base64 = match fields.next() {
            Some(v) => v,
            None => continue,
        };
        let matched = first.split(',').fold(false, |acc, pat| {
            let pat = pat.trim();
            if let Some(neg) = pat.strip_prefix('!') {
                if host_matches(neg, &host) {
                    return false;
                }
                acc
            } else {
                acc || host_matches(pat, &host)
            }
        });
        if !matched {
            continue;
        }
        if let Some(fp) = fingerprint_of_blob(key_base64) {
            found = Some(HostKeyEntry {
                key_type: key_type.to_string(),
                key_base64: key_base64.to_string(),
                fingerprint: fp,
                revoked,
            });
        }
    }
    found
}

/// 追加一条主机密钥记录。已存在完全相同的 (host, type, key) 时不重复写入。
pub fn append(path: &Path, host: &str, entry: &HostKeyEntry) -> std::io::Result<()> {
    let _guard = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let host = normalize_host(host);
    if let Some(existing) = lookup(path, &host) {
        if existing.key_type == entry.key_type && existing.key_base64 == entry.key_base64 {
            return Ok(());
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    let mut needs_newline = false;
    if let Ok(meta) = file.metadata() {
        if meta.len() > 0 {
            if let Ok(bytes) = fs::read(path) {
                needs_newline = !bytes.ends_with(b"\n");
            }
        }
    }
    if needs_newline {
        file.write_all(b"\n")?;
    }
    writeln!(file, "{} {}", host, entry.openssh_line())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matching() {
        assert!(host_matches("*.example.com", "a.example.com"));
        assert!(!host_matches("*.example.com", "example.com"));
        assert!(host_matches("192.0.2.?", "192.0.2.1"));
    }

    #[test]
    fn lookup_and_append() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        fs::write(
            &path,
            "# comment\n[10.0.0.1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n",
        )
        .unwrap();
        // 端口不在主机字段中，按主机匹配。
        let entry = lookup(&path, "10.0.0.1").unwrap();
        assert_eq!(entry.key_type, "ssh-ed25519");
        assert!(entry.fingerprint.starts_with("SHA256:"));
        assert!(!entry.revoked);
    }

    #[test]
    fn fingerprint_known_vector() {
        // 空 blob 的 SHA256 指纹稳定，用于校验编码逻辑。
        let fp = fingerprint_of_blob("").unwrap();
        assert_eq!(fp, "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU");
    }
}
