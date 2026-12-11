//! 远端 SFTP 文件管理：只读浏览、预览、上传下载、基础目录操作与在线编辑。

use std::io;
use std::time::{Duration, UNIX_EPOCH};

use russh_sftp::client::{fs::File, SftpSession};
use russh_sftp::protocol::OpenFlags;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::ssh::Connection;

pub const DEFAULT_PREVIEW_BYTES: u64 = 64 * 1024;
pub const MAX_PREVIEW_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_UPLOAD_BYTES: u64 = 100 << 20;
pub const MAX_EDIT_BYTES: u64 = 256 << 10;

pub type FmResult<T> = Result<T, String>;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub mode: String,
    pub is_dir: bool,
    pub mod_time: i64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Preview {
    pub path: String,
    pub size: u64,
    pub mode: String,
    pub mod_time: i64,
    pub text: String,
    pub truncated: bool,
    pub binary: bool,
    pub too_large: bool,
}

pub struct SftpClient {
    sftp: SftpSession,
}

impl SftpClient {
    pub async fn new(conn: &Connection) -> FmResult<Self> {
        let sftp = conn
            .open_sftp()
            .await
            .map_err(|e| format!("创建 SFTP 会话失败: {e}"))?;
        Ok(Self { sftp })
    }

    pub async fn close(&self) {
        let _ = self.sftp.close().await;
    }

    /// SFTP 会话默认目录（通常是用户家目录）。
    pub async fn getwd(&self) -> FmResult<String> {
        self.sftp
            .canonicalize(".")
            .await
            .map_err(|e| format!("获取远端当前目录失败: {e}"))
    }

    pub async fn list(&self, dir: &str) -> FmResult<Vec<Entry>> {
        let read_dir = self
            .sftp
            .read_dir(dir)
            .await
            .map_err(|e| format!("读取远端目录 {dir} 失败: {e}"))?;
        let mut entries = Vec::new();
        for entry in read_dir {
            let meta = entry.metadata();
            let name = entry.file_name();
            entries.push(Entry {
                path: join_path(dir, &name),
                name,
                size: meta.len(),
                mode: mode_string(&meta),
                is_dir: meta.is_dir(),
                mod_time: meta.mtime.map(|v| v as i64).unwrap_or(0),
            });
        }
        Ok(entries)
    }

    pub async fn stat(&self, path: &str) -> FmResult<(u64, String, bool, i64)> {
        let meta = self
            .sftp
            .symlink_metadata(path)
            .await
            .map_err(|e| format!("读取远端文件信息 {path} 失败: {e}"))?;
        Ok((
            meta.len(),
            mode_string(&meta),
            meta.is_dir(),
            meta.mtime.map(|v| v as i64).unwrap_or(0),
        ))
    }

    pub async fn preview(&self, path: &str, max_bytes: u64) -> FmResult<Preview> {
        let max_bytes = if max_bytes == 0 {
            DEFAULT_PREVIEW_BYTES
        } else {
            max_bytes
        };
        let meta = self
            .sftp
            .metadata(path)
            .await
            .map_err(|e| format!("读取远端文件信息 {path} 失败: {e}"))?;
        if meta.is_dir() {
            return Err("目标是目录，不能预览文件内容".into());
        }
        let size = meta.len();
        let mut preview = Preview {
            path: path.to_string(),
            size,
            mode: mode_string(&meta),
            mod_time: meta.mtime.map(|v| v as i64).unwrap_or(0),
            text: String::new(),
            truncated: false,
            binary: false,
            too_large: false,
        };
        if size > MAX_PREVIEW_FILE_BYTES {
            preview.too_large = true;
            return Ok(preview);
        }

        let mut file = self
            .sftp
            .open(path)
            .await
            .map_err(|e| format!("打开远端文件 {path} 失败: {e}"))?;
        let mut buf = vec![0u8; max_bytes as usize];
        let mut read = 0usize;
        while read < buf.len() {
            match file.read(&mut buf[read..]).await {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(err) => return Err(format!("读取远端文件 {path} 失败: {err}")),
            }
        }
        buf.truncate(read);
        preview.truncated = size > read as u64;
        if looks_binary(&buf) {
            preview.binary = true;
            return Ok(preview);
        }
        preview.text = String::from_utf8_lossy(&buf).to_string();
        Ok(preview)
    }

    /// 打开远端文件用于流式下载，返回文件与会大小。
    pub async fn open_read(&self, path: &str) -> FmResult<(File, u64)> {
        let clean = clean_remote_path(path)?;
        let meta = self
            .sftp
            .metadata(&clean)
            .await
            .map_err(|e| format!("读取远端文件信息 {clean} 失败: {e}"))?;
        if meta.is_dir() {
            return Err("目标是目录，不能下载".into());
        }
        let file = self
            .sftp
            .open(&clean)
            .await
            .map_err(|e| format!("打开远端文件 {clean} 失败: {e}"))?;
        Ok((file, meta.len()))
    }

    /// 上传/覆盖文件：先写同目录临时文件，再原子替换。
    pub async fn upload(&self, path: &str, data: &[u8], overwrite: bool) -> FmResult<u64> {
        let clean = clean_remote_path(path)?;
        let mut mode: u32 = 0o644;
        if let Ok(meta) = self.sftp.symlink_metadata(&clean).await {
            if meta.is_dir() {
                return Err("目标是目录，不能上传覆盖".into());
            }
            if !overwrite {
                return Err("目标已存在".into());
            }
            mode = meta.permissions.unwrap_or(0o644) & 0o7777;
        }
        let tmp = join_path(
            &parent_path(&clean),
            &format!(
                ".{}.upload-{}",
                base_name(&clean),
                chrono::Local::now()
                    .timestamp_nanos_opt()
                    .unwrap_or_default()
            ),
        );
        let mut file = self
            .sftp
            .open_with_flags(
                &tmp,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
            )
            .await
            .map_err(|e| format!("创建远端临时文件失败: {e}"))?;
        if let Err(err) = file.write_all(data).await {
            let _ = self.sftp.remove_file(&tmp).await;
            return Err(format!("上传失败: {err}"));
        }
        if let Err(err) = file.close().await {
            let _ = self.sftp.remove_file(&tmp).await;
            return Err(format!("关闭远端临时文件失败: {err}"));
        }
        // 保留原权限（尽力而为）。
        if let Ok(current) = self.sftp.symlink_metadata(&tmp).await {
            let mut attrs = current;
            attrs.permissions = Some(mode | 0o100000);
            let _ = self.sftp.set_metadata(&tmp, attrs).await;
        }
        if let Err(err) = self.replace_remote(&tmp, &clean).await {
            let _ = self.sftp.remove_file(&tmp).await;
            return Err(format!("保存远端文件 {clean} 失败: {err}"));
        }
        Ok(data.len() as u64)
    }

    async fn replace_remote(&self, tmp: &str, dest: &str) -> FmResult<()> {
        match self.sftp.posix_rename(tmp, dest).await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(_) => {}
        }
        if self.sftp.symlink_metadata(dest).await.is_ok() {
            self.sftp
                .remove_file(dest)
                .await
                .map_err(|e| e.to_string())?;
        }
        self.sftp.rename(tmp, dest).await.map_err(|e| e.to_string())
    }

    pub async fn rename(&self, old_path: &str, new_path: &str, overwrite: bool) -> FmResult<()> {
        let old_clean = clean_remote_path(old_path)?;
        let new_clean = clean_remote_path(new_path)?;
        if old_clean == new_clean {
            return Ok(());
        }
        self.sftp
            .symlink_metadata(&old_clean)
            .await
            .map_err(|e| format!("读取远端路径 {old_clean} 失败: {e}"))?;
        if let Ok(meta) = self.sftp.symlink_metadata(&new_clean).await {
            if meta.is_dir() {
                return Err("目标位置已存在同名目录".into());
            }
            if !overwrite {
                return Err("目标已存在".into());
            }
            self.sftp
                .remove_file(&new_clean)
                .await
                .map_err(|e| format!("删除已存在的目标失败: {e}"))?;
        }
        self.sftp
            .rename(&old_clean, &new_clean)
            .await
            .map_err(|e| format!("重命名 {old_clean} 失败: {e}"))
    }

    pub async fn mkdir(&self, path: &str) -> FmResult<()> {
        let clean = clean_remote_path(path)?;
        if self.sftp.symlink_metadata(&clean).await.is_ok() {
            return Err("目标已存在".into());
        }
        self.sftp
            .create_dir(&clean)
            .await
            .map_err(|e| format!("创建远端目录 {clean} 失败: {e}"))
    }

    pub async fn remove(&self, path: &str, recursive: bool) -> FmResult<()> {
        let clean = clean_remote_path(path)?;
        if clean == "/" {
            return Err("拒绝删除根目录".into());
        }
        let meta = self
            .sftp
            .symlink_metadata(&clean)
            .await
            .map_err(|e| format!("读取远端路径 {clean} 失败: {e}"))?;
        if !meta.is_dir() {
            return self
                .sftp
                .remove_file(&clean)
                .await
                .map_err(|e| format!("删除远端文件 {clean} 失败: {e}"));
        }
        if !recursive {
            return self
                .sftp
                .remove_dir(&clean)
                .await
                .map_err(|e| format!("删除远端目录 {clean} 失败（目录必须为空）: {e}"));
        }
        let read_dir = self
            .sftp
            .read_dir(&clean)
            .await
            .map_err(|e| format!("读取远端目录 {clean} 失败: {e}"))?;
        for entry in read_dir {
            let child = join_path(&clean, &entry.file_name());
            if entry.metadata().is_dir() {
                Box::pin(self.remove(&child, true)).await?;
            } else {
                self.sftp
                    .remove_file(&child)
                    .await
                    .map_err(|e| format!("删除 {child} 失败: {e}"))?;
            }
        }
        self.sftp
            .remove_dir(&clean)
            .await
            .map_err(|e| format!("删除远端目录 {clean} 失败: {e}"))
    }

    pub async fn save_text(&self, path: &str, data: &[u8]) -> FmResult<()> {
        if data.len() as u64 > MAX_EDIT_BYTES {
            return Err(format!("内容超过 {MAX_EDIT_BYTES} 字节限制"));
        }
        if data.contains(&0) {
            return Err("内容包含 NUL 字节，拒绝保存".into());
        }
        let clean = clean_remote_path(path)?;
        let meta = self
            .sftp
            .symlink_metadata(&clean)
            .await
            .map_err(|e| format!("读取远端文件 {clean} 失败: {e}"))?;
        if meta.is_dir() {
            return Err("目标是目录，不能保存".into());
        }
        let tmp = join_path(
            &parent_path(&clean),
            &format!(
                ".{}.save-{}",
                base_name(&clean),
                chrono::Local::now()
                    .timestamp_nanos_opt()
                    .unwrap_or_default()
            ),
        );
        let mut file = self
            .sftp
            .open_with_flags(
                &tmp,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
            )
            .await
            .map_err(|e| format!("创建临时文件失败: {e}"))?;
        if let Err(err) = file.write_all(data).await {
            let _ = self.sftp.remove_file(&tmp).await;
            return Err(format!("写入失败: {err}"));
        }
        if let Err(err) = file.close().await {
            let _ = self.sftp.remove_file(&tmp).await;
            return Err(format!("关闭临时文件失败: {err}"));
        }
        let mut attrs = meta;
        attrs.permissions = attrs.permissions.map(|p| p & 0o7777 | 0o100000);
        let _ = self.sftp.set_metadata(&tmp, attrs).await;
        if let Err(err) = self.replace_remote(&tmp, &clean).await {
            let _ = self.sftp.remove_file(&tmp).await;
            return Err(format!("保存 {clean} 失败: {err}"));
        }
        Ok(())
    }
}

/// 规范化远端绝对路径（POSIX）。兼容 Windows 盘符绝对路径。
pub fn clean_remote_path(p: &str) -> FmResult<String> {
    let p = p.trim();
    if p.is_empty() {
        return Err("路径不能为空".into());
    }
    if p.contains('\0') {
        return Err("路径包含非法字符".into());
    }
    let (rooted, normalized) = if p.starts_with('/') {
        (true, p.replace('\\', "/"))
    } else {
        let bytes = p.as_bytes();
        let is_drive = bytes.len() >= 3
            && bytes[1] == b':'
            && bytes[0].is_ascii_alphabetic()
            && (bytes[2] == b'/' || bytes[2] == b'\\');
        if !is_drive {
            return Err("请输入以 / 开头的绝对路径".into());
        }
        (false, p.replace('\\', "/"))
    };
    Ok(clean_posix(&normalized, rooted))
}

/// 把名称拼接到远端目录，名称必须是单个路径段。
pub fn join_remote(dir: &str, name: &str) -> FmResult<String> {
    let name = name.trim();
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err("名称不能为空，且不能包含 /".into());
    }
    let dir = clean_remote_path(dir)?;
    Ok(join_path(&dir, name))
}

/// 纯 POSIX 的路径清理（与 Go path.Clean 对齐）。
pub fn clean_posix(p: &str, rooted: bool) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    if rooted {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".into()
    } else {
        joined
    }
}

pub fn join_path(dir: &str, name: &str) -> String {
    if dir == "/" {
        return format!("/{name}");
    }
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

pub fn parent_path(path: &str) -> String {
    match path.rfind('/') {
        Some(0) => "/".to_string(),
        Some(idx) => path[..idx].to_string(),
        None => ".".to_string(),
    }
}

pub fn base_name(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

fn looks_binary(data: &[u8]) -> bool {
    data.contains(&0)
}

fn mode_string(meta: &russh_sftp::protocol::FileAttributes) -> String {
    let perms = meta.permissions.unwrap_or(0);
    let kind = if meta.is_dir() {
        'd'
    } else if meta.is_symlink() {
        'l'
    } else if meta.is_fifo() {
        'p'
    } else if meta.is_character() {
        'c'
    } else if meta.is_block() {
        'b'
    } else {
        '-'
    };
    let mut out = String::with_capacity(10);
    out.push(kind);
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    for (bit, ch) in bits {
        out.push(if perms & bit != 0 { ch } else { '-' });
    }
    out
}

pub fn mod_time_string(secs: i64) -> String {
    let dt = UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64);
    let dt: chrono::DateTime<chrono::Local> = dt.into();
    dt.format("%Y-%m-%d %H:%M").to_string()
}

pub fn human_size(size: u64) -> String {
    if size < 1024 {
        return format!("{size} B");
    }
    let units = ["KB", "MB", "GB", "TB", "PB", "EB"];
    let mut value = size as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < units.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{:.1} {}", value, units[unit])
}

/// 用于 `ReaderStream` 的 io 错误转换。
pub fn io_err(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_paths() {
        assert_eq!(
            clean_remote_path("/tmp/../etc/./passwd").unwrap(),
            "/etc/passwd"
        );
        assert_eq!(clean_remote_path("/").unwrap(), "/");
        assert_eq!(clean_remote_path("C:/tmp/x").unwrap(), "C:/tmp/x");
        assert!(clean_remote_path("tmp/x").is_err());
        assert!(clean_remote_path("/tmp/\0").is_err());
    }

    #[test]
    fn joins_names() {
        assert_eq!(join_remote("/tmp", "a.txt").unwrap(), "/tmp/a.txt");
        assert_eq!(join_remote("/", "a").unwrap(), "/a");
        assert!(join_remote("/tmp", "../x").is_err());
        assert!(join_remote("/tmp", "a/b").is_err());
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human_size(12), "12 B");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(10 * 1024 * 1024), "10.0 MB");
    }
}
