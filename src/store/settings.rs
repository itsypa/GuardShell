//! 软件设置（settings.json）：界面主题、默认页面、指标刷新间隔等本地偏好。
//!
//! 设置不包含任何连接凭据；纯本机 UI 偏好，写入配置文件所在目录（默认
//! `~/.config/guardshell/settings.json`），文件权限 0600。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::AppError;

pub const THEMES: [&str; 3] = ["dark", "light", "system"];
pub const DENSITIES: [&str; 2] = ["comfortable", "compact"];
pub const PAGES: [&str; 8] = [
    "dashboard",
    "ssh",
    "users",
    "fail2ban",
    "firewall",
    "sftp",
    "terminal",
    "audit",
];
pub const MIN_INTERVAL_SECS: u64 = 5;
pub const MAX_INTERVAL_SECS: u64 = 60;

/// 界面偏好。未知字段会被忽略，缺省字段使用默认值，便于平滑升级。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppSettings {
    /// dark | light | system
    pub theme: String,
    /// comfortable | compact
    pub density: String,
    /// 连接成功后默认打开的页面
    pub default_page: String,
    /// 总览指标刷新间隔（秒）
    pub metrics_interval: u64,
    /// 用户列表是否显示系统账号
    pub show_system_users: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            density: "comfortable".into(),
            default_page: "dashboard".into(),
            metrics_interval: 8,
            show_system_users: true,
        }
    }
}

impl AppSettings {
    /// 规范化并校验字段；返回错误时不会写入磁盘。
    pub fn validated(mut self) -> Result<Self, AppError> {
        self.theme = self.theme.trim().to_ascii_lowercase();
        if !THEMES.contains(&self.theme.as_str()) {
            return Err(AppError::new("主题只能是 dark、light 或 system"));
        }
        self.density = self.density.trim().to_ascii_lowercase();
        if !DENSITIES.contains(&self.density.as_str()) {
            return Err(AppError::new("界面密度只能是 comfortable 或 compact"));
        }
        self.default_page = self.default_page.trim().to_ascii_lowercase();
        if !PAGES.contains(&self.default_page.as_str()) {
            return Err(AppError::new("默认页面不在可选范围内"));
        }
        if !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&self.metrics_interval) {
            return Err(AppError::new(format!(
                "指标刷新间隔需在 {MIN_INTERVAL_SECS}–{MAX_INTERVAL_SECS} 秒之间"
            )));
        }
        Ok(self)
    }
}

pub struct SettingsStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl SettingsStore {
    /// `path` 为空时使用默认配置目录。服务端通常传入 profiles.json 同目录的
    /// settings.json，方便测试与便携部署。
    pub fn new(path: Option<PathBuf>) -> Result<Self, AppError> {
        let path = match path {
            Some(p) => p,
            None => super::default_config_dir()?.join("settings.json"),
        };
        Ok(Self {
            path,
            lock: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 读取设置；文件缺失或损坏时回退默认值（不覆盖原文件）。
    pub fn get(&self) -> AppSettings {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.load()
    }

    pub fn save(&self, settings: AppSettings) -> Result<AppSettings, AppError> {
        let settings = settings.validated()?;
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.write(&settings)?;
        Ok(settings)
    }

    /// 恢复默认设置并写入磁盘。
    pub fn reset(&self) -> Result<AppSettings, AppError> {
        let settings = AppSettings::default();
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        self.write(&settings)?;
        Ok(settings)
    }

    fn load(&self) -> AppSettings {
        fs::read(&self.path)
            .ok()
            .and_then(|data| serde_json::from_slice::<AppSettings>(&data).ok())
            .and_then(|s| s.validated().ok())
            .unwrap_or_default()
    }

    fn write(&self, settings: &AppSettings) -> Result<(), AppError> {
        let data = serde_json::to_vec_pretty(settings)
            .map_err(|e| AppError::internal(format!("序列化软件设置失败: {e}")))?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AppError::internal(format!("创建配置目录失败: {e}")))?;
        }
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, data).map_err(|e| AppError::internal(format!("写入软件设置失败: {e}")))?;
        super::restrict(&tmp, false);
        fs::rename(&tmp, &self.path)
            .map_err(|e| AppError::internal(format!("保存软件设置失败: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store(tag: &str) -> (SettingsStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "guardshell-settings-{}-{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let store = SettingsStore::new(Some(dir.join("settings.json"))).unwrap();
        (store, dir)
    }

    #[test]
    fn defaults_without_file() {
        let (store, dir) = temp_store("default");
        assert_eq!(store.get(), AppSettings::default());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_and_reload() {
        let (store, dir) = temp_store("save");
        let saved = store
            .save(AppSettings {
                theme: "light".into(),
                density: "compact".into(),
                default_page: "users".into(),
                metrics_interval: 15,
                show_system_users: false,
            })
            .unwrap();
        assert_eq!(saved.theme, "light");
        let store2 = SettingsStore::new(Some(dir.join("settings.json"))).unwrap();
        assert_eq!(store2.get().default_page, "users");
        assert!(!store2.get().show_system_users);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_values() {
        let (store, dir) = temp_store("invalid");
        let bad = AppSettings {
            theme: "neon".into(),
            ..AppSettings::default()
        };
        assert!(store.save(bad).is_err());
        let bad = AppSettings {
            metrics_interval: 1,
            ..AppSettings::default()
        };
        assert!(store.save(bad).is_err());
        let bad = AppSettings {
            default_page: "../etc".into(),
            ..AppSettings::default()
        };
        assert!(store.save(bad).is_err());
        // 非法文件回退默认值
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("settings.json"), b"{oops").unwrap();
        assert_eq!(store.get(), AppSettings::default());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reset_restores_defaults() {
        let (store, dir) = temp_store("reset");
        store
            .save(AppSettings {
                theme: "light".into(),
                ..AppSettings::default()
            })
            .unwrap();
        let reset = store.reset().unwrap();
        assert_eq!(reset, AppSettings::default());
        assert_eq!(store.get(), AppSettings::default());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalizes_case_and_spaces() {
        let (store, dir) = temp_store("normalize");
        let saved = store
            .save(AppSettings {
                theme: "  SYSTEM ".into(),
                density: "Compact".into(),
                ..AppSettings::default()
            })
            .unwrap();
        assert_eq!(saved.theme, "system");
        assert_eq!(saved.density, "compact");
        let _ = fs::remove_dir_all(&dir);
    }
}
