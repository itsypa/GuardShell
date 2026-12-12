//! 本机凭据存储：保存连接所需的密码、私钥文本与私钥口令。
//!
//! 文件放在 `profiles.json` 同目录的 `secrets.json`，仅当前用户可读（Unix 0600；
//! Windows 下位于用户配置目录，继承该目录的 ACL）。凭据不会出现在 profiles.json
//! 或审计日志中。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::AppError;

use super::{default_config_dir, restrict};

/// 单台服务器的凭据。字段为空表示未保存。
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SecretEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_passphrase: Option<String>,
}

impl SecretEntry {
    pub fn has_any(&self) -> bool {
        self.password.as_ref().is_some_and(|v| !v.is_empty())
            || self.key_text.as_ref().is_some_and(|v| !v.is_empty())
            || self
                .key_passphrase
                .as_ref()
                .is_some_and(|v| !v.is_empty())
    }

    fn normalize(mut self) -> Self {
        fn clean(value: Option<String>) -> Option<String> {
            value
                .map(|v| v.trim_end_matches(['\r', '\n']).to_string())
                .filter(|v| !v.trim().is_empty())
        }
        self.password = clean(self.password);
        self.key_text = clean(self.key_text);
        self.key_passphrase = clean(self.key_passphrase);
        self
    }
}

pub struct SecretStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl SecretStore {
    pub fn new(path: Option<PathBuf>) -> Result<Self, AppError> {
        let path = match path {
            Some(p) => p,
            None => default_config_dir()?.join("secrets.json"),
        };
        Ok(Self {
            path,
            lock: Mutex::new(()),
        })
    }

    /// 与 profiles 同目录，便于便携部署与测试隔离。
    pub fn for_profiles(profiles_path: Option<&Path>) -> Result<Self, AppError> {
        match profiles_path.and_then(|p| p.parent()) {
            Some(dir) => Self::new(Some(dir.join("secrets.json"))),
            None => Self::new(None),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load(&self) -> BTreeMap<String, SecretEntry> {
        fs::read(&self.path)
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default()
    }

    pub fn get(&self, name: &str) -> Option<SecretEntry> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load().remove(name)
    }

    pub fn set(&self, name: &str, entry: SecretEntry) -> Result<(), AppError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AppError::new("配置名称不能为空"));
        }
        let entry = entry.normalize();
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut map = self.load();
        if entry.has_any() {
            map.insert(name.to_string(), entry);
        } else {
            map.remove(name);
        }
        self.write(&map)
    }

    pub fn delete(&self, name: &str) -> Result<(), AppError> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut map = self.load();
        if map.remove(name.trim()).is_none() {
            return Ok(());
        }
        self.write(&map)
    }

    fn write(&self, map: &BTreeMap<String, SecretEntry>) -> Result<(), AppError> {
        let data = serde_json::to_vec_pretty(map)
            .map_err(|e| AppError::internal(format!("序列化凭据失败: {e}")))?;
        let tmp = self.path.with_extension("json.tmp");
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AppError::internal(format!("创建凭据目录失败: {e}")))?;
        }
        fs::write(&tmp, data).map_err(|e| AppError::internal(format!("写入凭据失败: {e}")))?;
        restrict(&tmp, false);
        fs::rename(&tmp, &self.path)
            .map_err(|e| AppError::internal(format!("保存凭据失败: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::new(Some(dir.path().join("secrets.json"))).unwrap();
        assert!(store.get("web").is_none());
        store
            .set(
                "web",
                SecretEntry {
                    password: Some("p@ss".into()),
                    key_text: None,
                    key_passphrase: None,
                },
            )
            .unwrap();
        let got = store.get("web").unwrap();
        assert_eq!(got.password.as_deref(), Some("p@ss"));
        assert!(got.has_any());
        store.delete("web").unwrap();
        assert!(store.get("web").is_none());
    }

    #[test]
    fn empty_entry_removes_secret() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::new(Some(dir.path().join("secrets.json"))).unwrap();
        store
            .set(
                "web",
                SecretEntry {
                    key_text: Some("KEY".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        store.set("web", SecretEntry::default()).unwrap();
        assert!(store.get("web").is_none());
    }

    #[test]
    fn trims_trailing_newlines_but_keeps_key_body() {
        let entry = SecretEntry {
            key_text: Some("-----BEGIN KEY-----\nabc\n-----END KEY-----\n\n".into()),
            ..Default::default()
        }
        .normalize();
        let text = entry.key_text.unwrap();
        assert!(text.starts_with("-----BEGIN KEY-----"));
        assert!(!text.ends_with('\n'));
    }
}
