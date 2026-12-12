//! 本地持久化：连接配置（profiles.json）、软件设置（settings.json）与审计日志
//! （audit.log，JSON Lines）。

pub mod secrets;
pub mod settings;

pub use secrets::{SecretEntry, SecretStore};
pub use settings::{AppSettings, SettingsStore};

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::AppError;

/// 返回 GuardShell 的本地配置目录（不存在时创建）。
pub fn default_config_dir() -> Result<PathBuf, AppError> {
    let base = dirs::config_dir().ok_or_else(|| AppError::internal("无法定位用户配置目录"))?;
    let dir = base.join("guardshell");
    fs::create_dir_all(&dir).map_err(|e| AppError::internal(format!("创建配置目录失败: {e}")))?;
    restrict(&dir, true);
    Ok(dir)
}

pub(crate) fn restrict(path: &Path, dir: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(if dir { 0o700 } else { 0o600 });
            let _ = fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    let _ = (path, dir);
}

fn default_auth_method() -> String {
    "password".to_string()
}

/// 保存的连接配置。密码与私钥口令存放在同目录的 `secrets.json`。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileDescriptor {
    pub name: String,
    pub host: String,
    #[serde(default)]
    pub port: u16,
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    /// `password` 或 `key`。旧配置缺省为 password。
    #[serde(default = "default_auth_method")]
    pub auth_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remark: Option<String>,
}

pub struct ProfileStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl ProfileStore {
    pub fn new(path: Option<PathBuf>) -> Result<Self, AppError> {
        let path = match path {
            Some(p) => p,
            None => default_config_dir()?.join("profiles.json"),
        };
        Ok(Self {
            path,
            lock: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load(&self) -> Vec<ProfileDescriptor> {
        fs::read(&self.path)
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default()
    }

    pub fn list(&self) -> Vec<ProfileDescriptor> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut list = self.load();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    pub fn save(&self, mut profile: ProfileDescriptor) -> Result<(), AppError> {
        profile.name = profile.name.trim().to_string();
        if profile.name.is_empty() {
            return Err(AppError::new("配置名称不能为空"));
        }
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut list = self.load();
        let mut replaced = false;
        for item in &mut list {
            if item.name == profile.name {
                *item = profile.clone();
                replaced = true;
            }
        }
        if !replaced {
            list.push(profile);
        }
        self.write(&list)
    }

    pub fn delete(&self, name: &str) -> Result<(), AppError> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let list = self.load();
        let out: Vec<_> = list.into_iter().filter(|p| p.name != name).collect();
        self.write(&out)
    }

    fn write(&self, list: &[ProfileDescriptor]) -> Result<(), AppError> {
        let data = serde_json::to_vec_pretty(list)
            .map_err(|e| AppError::internal(format!("序列化连接配置失败: {e}")))?;
        let tmp = self.path.with_extension("json.tmp");
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AppError::internal(format!("创建配置目录失败: {e}")))?;
        }
        fs::write(&tmp, data).map_err(|e| AppError::internal(format!("写入连接配置失败: {e}")))?;
        restrict(&tmp, false);
        fs::rename(&tmp, &self.path)
            .map_err(|e| AppError::internal(format!("保存连接配置失败: {e}")))?;
        Ok(())
    }
}

/// 审计日志条目。只记录操作行为，不记录密码。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub time: String,
    pub action: String,
    pub target: String,
    pub user: String,
    pub outcome: String,
}

pub struct AuditLog {
    path: PathBuf,
    lock: Mutex<()>,
}

impl AuditLog {
    pub fn new(path: Option<PathBuf>) -> Result<Self, AppError> {
        let path = match path {
            Some(p) => p,
            None => default_config_dir()?.join("audit.log"),
        };
        Ok(Self {
            path,
            lock: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn add(&self, mut entry: AuditEntry) {
        entry.time = rfc3339_now();
        let Ok(mut data) = serde_json::to_vec(&entry) else {
            return;
        };
        data.push(b'\n');
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            restrict(&self.path, false);
            let _ = file.write_all(&data);
        }
    }

    pub fn recent(&self, n: usize) -> Vec<AuditEntry> {
        let n = if n == 0 { 100 } else { n };
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(data) = fs::read(&self.path) else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&data);
        let lines: Vec<&str> = text
            .trim()
            .split('\n')
            .filter(|line| !line.trim().is_empty())
            .collect();
        let start = lines.len().saturating_sub(n);
        let mut entries: Vec<AuditEntry> = lines[start..]
            .iter()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        // 最新的在前。
        entries.reverse();
        entries
    }
}

/// 本地时间 RFC3339（带时区偏移），与 Go 的 time.RFC3339 对齐。
pub fn rfc3339_now() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

/// 当前操作系统用户名，用于连接表单默认值。
pub fn current_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default()
}

#[allow(dead_code)]
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_roundtrip() {
        let dir = std::env::temp_dir().join(format!("guardshell-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = ProfileStore::new(Some(dir.join("profiles.json"))).unwrap();
        store
            .save(ProfileDescriptor {
                name: " test ".into(),
                host: "example.com".into(),
                port: 22,
                user: "root".into(),
                key_path: Some("C:/keys/id_ed25519".into()),
                auth_method: "key".into(),
                group: Some("prod".into()),
                remark: Some("测试".into()),
            })
            .unwrap();
        let list = store.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "test");
        assert_eq!(list[0].group.as_deref(), Some("prod"));
        store.delete("test").unwrap();
        assert!(store.list().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_recent_newest_first() {
        let dir = std::env::temp_dir().join(format!("guardshell-audit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log = AuditLog::new(Some(dir.join("audit.log"))).unwrap();
        for i in 0..3 {
            log.add(AuditEntry {
                time: String::new(),
                action: format!("a{i}"),
                target: "t".into(),
                user: "u".into(),
                outcome: "成功".into(),
            });
        }
        let recent = log.recent(2);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].action, "a2");
        assert_eq!(recent[1].action, "a1");
        let _ = fs::remove_dir_all(&dir);
    }
}
