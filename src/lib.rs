//! GuardShell —— SSH 安全运维面板（Rust 重写）。
//!
//! 结构：
//! - `ssh`：SSH 连接、TOFU 主机指纹、命令执行、SFTP 会话
//! - `security`：sshd / fail2ban / 防火墙的只读采集与加固操作
//! - `filemgr`：远端文件浏览、上传下载、在线编辑
//! - `store`：连接配置与审计日志
//! - `server`：本地回环 HTTP API（axum）
//! - `ui`：桌面窗口（WebView2 / wry）
//! - `webui`：内嵌前端静态资源

pub mod cli;
pub mod error;
pub mod filemgr;
pub mod security;
pub mod server;
pub mod ssh;
pub mod store;
pub mod ui;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
