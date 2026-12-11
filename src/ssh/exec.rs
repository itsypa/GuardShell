//! 单条远端命令执行与 SFTP 会话建立。

use std::time::Duration;

use russh::client::Handle;
use russh::{Channel, ChannelMsg};
use russh_sftp::client::SftpSession;

use super::client::ClientHandler;

#[derive(Debug, Clone)]
pub enum ExecError {
    /// 命令返回非零退出码，output 为合并后的 stdout/stderr。
    Command { output: String, status: u32 },
    /// 命令超时（未拿到退出码）。
    Timeout(u64),
    /// 传输或协议错误。
    Transport(String),
}

impl ExecError {
    pub fn output(&self) -> &str {
        match self {
            ExecError::Command { output, .. } => output,
            _ => "",
        }
    }

    pub fn status(&self) -> Option<u32> {
        match self {
            ExecError::Command { status, .. } => Some(*status),
            _ => None,
        }
    }
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecError::Command { status, .. } => write!(f, "exit status {status}"),
            ExecError::Timeout(secs) => write!(f, "远端命令超时（{secs} 秒）"),
            ExecError::Transport(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for ExecError {}

impl From<russh::Error> for ExecError {
    fn from(err: russh::Error) -> Self {
        ExecError::Transport(format!("SSH 通道错误: {err}"))
    }
}

impl From<russh_sftp::client::error::Error> for ExecError {
    fn from(err: russh_sftp::client::error::Error) -> Self {
        ExecError::Transport(format!("SFTP 错误: {err}"))
    }
}

/// 执行命令并等待退出。超时或通道断开都返回错误。
pub async fn run_command(
    handle: &mut Handle<ClientHandler>,
    command: &str,
    timeout: Duration,
) -> Result<String, ExecError> {
    run_command_with_input(handle, command, None, timeout).await
}

/// 执行命令，可选向远端 stdin 写入数据（例如 `chpasswd`）。
pub async fn run_command_with_input(
    handle: &mut Handle<ClientHandler>,
    command: &str,
    input: Option<&str>,
    timeout: Duration,
) -> Result<String, ExecError> {
    match tokio::time::timeout(timeout, run_inner(handle, command, input)).await {
        Ok(result) => result,
        Err(_) => Err(ExecError::Timeout(timeout.as_secs())),
    }
}

async fn run_inner(
    handle: &mut Handle<ClientHandler>,
    command: &str,
    input: Option<&str>,
) -> Result<String, ExecError> {
    let mut channel: Channel<russh::client::Msg> = handle.channel_open_session().await?;
    channel.exec(true, command).await?;
    if let Some(input) = input {
        channel.data(input.as_bytes()).await?;
        channel.eof().await?;
    }

    let mut output: Vec<u8> = Vec::new();
    let mut status: Option<u32> = None;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => output.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, ext } => {
                if ext == 1 {
                    output.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
            ChannelMsg::Eof => {}
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    let text = String::from_utf8_lossy(&output).to_string();
    match status {
        Some(0) | None => Ok(text),
        Some(code) => Err(ExecError::Command {
            output: text,
            status: code,
        }),
    }
}

/// 在已认证连接上打开 SFTP 子系统。
pub async fn open_sftp(handle: &Handle<ClientHandler>) -> Result<SftpSession, ExecError> {
    let channel = handle.channel_open_session().await?;
    channel.request_subsystem(true, "sftp").await?;
    let stream = channel.into_stream();
    SftpSession::new(stream).await.map_err(ExecError::from)
}
