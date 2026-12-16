//! 单条远端命令执行与 SFTP 会话建立。

use std::time::Duration;

use russh::client::Handle;
use russh::{Channel, ChannelMsg};
use russh_sftp::client::SftpSession;
use tokio::sync::mpsc;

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

/// 终端流式执行过程中的增量事件。
#[derive(Debug, Clone)]
pub enum StreamEvent {
    /// 增量输出；`stderr` 表示来自远端 stderr。
    Data { stderr: bool, text: String },
    /// 输出已达到上限，后续内容不再转发（远端命令仍继续执行到结束）。
    Truncated,
}

#[derive(Debug, Clone)]
pub struct StreamResult {
    /// 合并 stdout/stderr 后的完整输出（超限时在 `max_output` 处截断）。
    pub output: String,
    pub truncated: bool,
}

/// 执行命令并把输出增量推送到 `events`，用于终端实时展示。
///
/// 输出最多保留 `max_output` 字节；超过后发送一次 `StreamEvent::Truncated`，
/// 后续字节丢弃但仍等待远端退出以拿到退出码。`events` 接收端关闭时，
/// 主动丢弃 SSH 通道并返回传输错误，避免无人读取时后台空转。
pub async fn run_command_stream(
    handle: &mut Handle<ClientHandler>,
    command: &str,
    max_output: usize,
    timeout: Duration,
    events: mpsc::Sender<StreamEvent>,
    mut input: mpsc::Receiver<Vec<u8>>,
) -> Result<StreamResult, ExecError> {
    match tokio::time::timeout(
        timeout,
        run_stream_inner(handle, command, max_output, events, &mut input),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(ExecError::Timeout(timeout.as_secs())),
    }
}

/// 把一段原始字节按 UTF-8 边界解码成可安全展示的文本。
/// `pending` 保留跨分片被截断的多字节字符，下一次数据到达后继续解码。
fn decode_stream_chunk(pending: &mut Vec<u8>) -> String {
    match std::str::from_utf8(pending) {
        Ok(text) => {
            let out = text.to_string();
            pending.clear();
            out
        }
        Err(err) if err.error_len().is_none() => {
            let valid = err.valid_up_to();
            let out = String::from_utf8_lossy(&pending[..valid]).to_string();
            pending.drain(..valid);
            out
        }
        Err(_) => {
            let out = String::from_utf8_lossy(pending).to_string();
            pending.clear();
            out
        }
    }
}

/// 通道结束时把剩余字节按 lossy 方式输出（可能包含不完整的多字节字符）。
fn flush_stream_pending(pending: &mut Vec<u8>) -> String {
    let text = String::from_utf8_lossy(pending).to_string();
    pending.clear();
    text
}

async fn run_stream_inner(
    handle: &mut Handle<ClientHandler>,
    command: &str,
    max_output: usize,
    events: mpsc::Sender<StreamEvent>,
    input: &mut mpsc::Receiver<Vec<u8>>,
) -> Result<StreamResult, ExecError> {
    let mut channel: Channel<russh::client::Msg> = handle.channel_open_session().await?;
    // 分配伪终端，让 sudo、read、确认提示等需要 TTY/stdin 的交互命令正常工作。
    channel
        .request_pty(true, "xterm-256color", 140, 40, 0, 0, &[])
        .await?;
    channel.exec(true, command).await?;

    let mut output: Vec<u8> = Vec::new();
    let mut pending_out: Vec<u8> = Vec::new();
    let mut pending_err: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut status: Option<u32> = None;

    loop {
        // 同时等待远端输出和前端输入的交互数据；输入通道关闭意味着
        // 浏览器已离开终端页面，此时主动结束远端命令，避免无人值守等待。
        let msg = tokio::select! {
            maybe = input.recv() => {
                match maybe {
                    Some(data) => {
                        if !data.is_empty() {
                            channel.data(data.as_slice()).await?;
                        }
                        continue;
                    }
                    None => {
                        return Err(ExecError::Transport("终端会话已关闭".into()));
                    }
                }
            }
            msg = channel.wait() => msg,
        };
        let Some(msg) = msg else { break };
        match msg {
            ChannelMsg::Data { data } => {
                forward_stream_chunk(
                    &data,
                    false,
                    max_output,
                    &mut output,
                    &mut pending_out,
                    &mut truncated,
                    &events,
                )
                .await?;
            }
            ChannelMsg::ExtendedData { data, ext } => {
                if ext == 1 {
                    forward_stream_chunk(
                        &data,
                        true,
                        max_output,
                        &mut output,
                        &mut pending_err,
                        &mut truncated,
                        &events,
                    )
                    .await?;
                }
            }
            ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
            ChannelMsg::Eof => {}
            ChannelMsg::Close => break,
            _ => {}
        }
    }

    for (stderr, pending) in [(false, &mut pending_out), (true, &mut pending_err)] {
        if !pending.is_empty() {
            let text = flush_stream_pending(pending);
            if !text.is_empty()
                && events
                    .send(StreamEvent::Data { stderr, text })
                    .await
                    .is_err()
            {
                return Err(ExecError::Transport("终端输出流已关闭".into()));
            }
        }
    }

    let text = String::from_utf8_lossy(&output).to_string();
    match status {
        Some(0) | None => Ok(StreamResult {
            output: text,
            truncated,
        }),
        Some(code) => Err(ExecError::Command {
            output: text,
            status: code,
        }),
    }
}

async fn forward_stream_chunk(
    bytes: &[u8],
    stderr: bool,
    max_output: usize,
    output: &mut Vec<u8>,
    pending: &mut Vec<u8>,
    truncated: &mut bool,
    events: &mpsc::Sender<StreamEvent>,
) -> Result<(), ExecError> {
    let mut rest = bytes;
    let taken = if output.len() < max_output {
        let take = rest.len().min(max_output - output.len());
        let (part, tail) = rest.split_at(take);
        output.extend_from_slice(part);
        rest = tail;
        part
    } else {
        &[][..]
    };
    if !taken.is_empty() {
        pending.extend_from_slice(taken);
        let text = decode_stream_chunk(pending);
        if !text.is_empty()
            && events
                .send(StreamEvent::Data { stderr, text })
                .await
                .is_err()
        {
            return Err(ExecError::Transport("终端输出流已关闭".into()));
        }
    }
    if !rest.is_empty() && !*truncated {
        *truncated = true;
        if events.send(StreamEvent::Truncated).await.is_err() {
            return Err(ExecError::Transport("终端输出流已关闭".into()));
        }
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::{decode_stream_chunk, flush_stream_pending};

    #[test]
    fn stream_decode_waits_for_split_multibyte_char() {
        // “你” 的 UTF-8 编码是 E4 BD A0，分片在第三个字节处被截断。
        let mut pending = vec![0xE4, 0xBD];
        assert_eq!(decode_stream_chunk(&mut pending), "");
        assert_eq!(pending, vec![0xE4, 0xBD]);
        pending.push(0xA0);
        assert_eq!(decode_stream_chunk(&mut pending), "你");
        assert!(pending.is_empty());
    }

    #[test]
    fn stream_decode_flushes_incomplete_tail_lossy() {
        let mut pending = vec![0xE4, 0xBD];
        let text = flush_stream_pending(&mut pending);
        assert_eq!(text, "\u{FFFD}");
        assert!(pending.is_empty());
    }

    #[test]
    fn stream_decode_replaces_invalid_sequence() {
        let mut pending = b"ok\xff!".to_vec();
        assert_eq!(decode_stream_chunk(&mut pending), "ok\u{FFFD}!");
        assert!(pending.is_empty());
    }
}
