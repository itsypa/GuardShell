//! 远端命令执行抽象与通用错误处理。

use std::future::Future;
use std::pin::Pin;

use base64::Engine;
use chrono::Local;

use crate::ssh::ExecError;

/// 对远端命令执行能力的最小抽象，便于安全模块单元测试。
pub trait Runner: Send + Sync {
    fn run<'a>(
        &'a self,
        command: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, ExecError>> + Send + 'a>>;

    /// 向待执行命令的 stdin 写入数据；默认实现表示不支持。
    fn run_with_stdin<'a>(
        &'a self,
        _command: &'a str,
        _input: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, ExecError>> + Send + 'a>> {
        Box::pin(async move {
            Err(ExecError::Transport(
                "当前执行后端不支持向远端 stdin 写入数据".into(),
            ))
        })
    }
}

impl Runner for crate::ssh::Connection {
    fn run<'a>(
        &'a self,
        command: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, ExecError>> + Send + 'a>> {
        Box::pin(async move { crate::ssh::Connection::run(self, command).await })
    }

    fn run_with_stdin<'a>(
        &'a self,
        command: &'a str,
        input: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, ExecError>> + Send + 'a>> {
        Box::pin(async move { crate::ssh::Connection::run_stdin(self, command, Some(input)).await })
    }
}

/// 一次安全操作的结果，供 UI 展示。
#[derive(Clone, Debug, Default)]
pub struct OpResult {
    pub message: String,
    pub steps: Vec<String>,
    pub warnings: Vec<String>,
    pub backup: String,
}

impl OpResult {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            ..Default::default()
        }
    }

    pub fn add_step(&mut self, step: impl Into<String>) {
        self.steps.push(step.into());
    }

    pub fn add_warning(&mut self, warning: impl Into<String>) {
        self.warnings.push(warning.into());
    }
}

#[derive(Debug, Clone)]
pub struct CommandError {
    pub command: String,
    pub output: String,
    pub message: String,
    pub status: Option<i32>,
}

impl CommandError {
    pub fn new(
        command: impl Into<String>,
        output: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            command: command.into(),
            output: output.into(),
            message: message.into(),
            status: None,
        }
    }
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cmd = truncate_chars(&self.command, 300, "…");
        let out = truncate_chars(&self.output, 2000, "…");
        if out.is_empty() {
            write!(f, "远端命令失败: {cmd}: {}", self.message)
        } else {
            write!(f, "远端命令失败: {cmd}: {}; 输出: {out}", self.message)
        }
    }
}

impl std::error::Error for CommandError {}

#[derive(Debug, Clone)]
pub struct SudoError {
    pub output: String,
    pub message: String,
}

impl std::fmt::Display for SudoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "远端 sudo 不可用：GuardShell 需要免密 sudo（NOPASSWD）权限，请在服务器上为当前用户配置 sudoers。原始输出：{}",
            self.output
        )
    }
}

impl std::error::Error for SudoError {}

#[derive(Debug, Clone)]
pub enum SecurityError {
    Command(CommandError),
    Sudo(SudoError),
    Other(String),
}

impl std::fmt::Display for SecurityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecurityError::Command(e) => write!(f, "{e}"),
            SecurityError::Sudo(e) => write!(f, "{e}"),
            SecurityError::Other(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for SecurityError {}

impl SecurityError {
    pub fn is_sudo(&self) -> bool {
        matches!(self, SecurityError::Sudo(_))
    }

    pub fn output(&self) -> &str {
        match self {
            SecurityError::Command(e) => &e.output,
            SecurityError::Sudo(e) => &e.output,
            SecurityError::Other(_) => "",
        }
    }

    pub fn status(&self) -> Option<i32> {
        match self {
            SecurityError::Command(e) => e.status,
            _ => None,
        }
    }
}

// 让 CommandError 保留可选的退出码，run_bool 需要区分退出码 1。
impl CommandError {
    pub fn with_status(mut self, status: Option<i32>) -> Self {
        self.status = status;
        self
    }
}

fn truncate_chars(s: &str, max: usize, suffix: &str) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push_str(suffix);
    out
}

fn looks_like_sudo_failure(output: &str) -> bool {
    let s = output.to_lowercase();
    s.contains("a password is required")
        || s.contains("a terminal is required")
        || s.contains("no tty present")
        || s.contains("sudo: sorry")
        || s.contains("sudo: command not found")
        || s.contains("sudo: not found")
}

fn first_non_empty<'a>(vals: &[&'a str]) -> &'a str {
    for v in vals {
        if !v.trim().is_empty() {
            return v;
        }
    }
    ""
}

/// 执行命令并规范化错误；失败时也返回合并输出。
pub async fn run<R: Runner + ?Sized>(r: &R, cmd: &str) -> Result<String, SecurityError> {
    match r.run(cmd).await {
        Ok(out) => Ok(out.trim_end_matches([' ', '\t', '\r', '\n']).to_string()),
        Err(err) => {
            let text = err
                .output()
                .trim_end_matches([' ', '\t', '\r', '\n'])
                .to_string();
            if looks_like_sudo_failure(&text) {
                return Err(SecurityError::Sudo(SudoError {
                    output: first_non_empty(&[&text, &err.to_string()]).to_string(),
                    message: err.to_string(),
                }));
            }
            Err(SecurityError::Command(
                CommandError::new(cmd, text, err.to_string())
                    .with_status(err.status().map(|s| s as i32)),
            ))
        }
    }
}

/// 用于“存在/不存在”这类以退出码 1 表示否定的命令。
pub async fn run_bool<R: Runner + ?Sized>(r: &R, cmd: &str) -> Result<bool, SecurityError> {
    match r.run(cmd).await {
        Ok(_) => Ok(true),
        Err(err) => {
            if err.status() == Some(1) {
                return Ok(false);
            }
            let text = err
                .output()
                .trim_end_matches([' ', '\t', '\r', '\n'])
                .to_string();
            if looks_like_sudo_failure(&text) {
                return Err(SecurityError::Sudo(SudoError {
                    output: first_non_empty(&[&text, &err.to_string()]).to_string(),
                    message: err.to_string(),
                }));
            }
            Err(SecurityError::Command(
                CommandError::new(cmd, text, err.to_string())
                    .with_status(err.status().map(|s| s as i32)),
            ))
        }
    }
}

/// POSIX shell 单引号转义。
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// 以 root 身份执行一段受控脚本。
pub fn sudo_sh(script: &str) -> String {
    format!("sudo -n sh -c {}", shell_quote(script))
}

pub async fn command_exists<R: Runner + ?Sized>(r: &R, name: &str) -> bool {
    matches!(
        run_bool(
            r,
            &format!("command -v {} >/dev/null 2>&1", shell_quote(name))
        )
        .await,
        Ok(true)
    )
}

/// 读取远端文件；普通读取失败时回退到 sudo。第二个返回值表示文件是否存在。
pub async fn read_file<R: Runner + ?Sized>(
    r: &R,
    path: &str,
) -> Result<(String, bool), SecurityError> {
    let out = match run(r, &format!("cat {} 2>&1", shell_quote(path))).await {
        Ok(out) => return Ok((out, true)),
        Err(err) => err,
    };
    let sudo = run(r, &sudo_sh(&format!("cat {}", shell_quote(path)))).await;
    match sudo {
        Ok(out) => Ok((out, true)),
        Err(sudo_err) => {
            if is_missing_output(out.output()) || is_missing_output(sudo_err.output()) {
                return Ok((String::new(), false));
            }
            if sudo_err.is_sudo() {
                return Err(sudo_err);
            }
            Err(out)
        }
    }
}

fn is_missing_output(s: &str) -> bool {
    let s = s.to_lowercase();
    s.contains("no such file or directory") || (s.contains("cannot open") && s.contains("no such"))
}

/// 以 root 身份覆盖写文件，保留 inode/属主/权限。
pub async fn write_file_root<R: Runner + ?Sized>(
    r: &R,
    path: &str,
    content: &str,
) -> Result<(), SecurityError> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());
    let script = format!(
        "umask 022; printf %s {} | base64 -d | tee {} >/dev/null",
        shell_quote(&b64),
        shell_quote(path)
    );
    run(r, &sudo_sh(&script))
        .await
        .map(|_| ())
        .map_err(|err| SecurityError::Other(format!("写入 {path} 失败: {err}")))
}

/// 修改前备份文件，返回本次备份路径。
pub async fn backup_file<R: Runner + ?Sized>(r: &R, path: &str) -> Result<String, SecurityError> {
    let ts = Local::now().format("%Y%m%d-%H%M%S").to_string();
    let backup = format!("{path}.guardshell-{ts}.bak");
    let script = format!("cp -a {} {}", shell_quote(path), shell_quote(&backup));
    run(r, &sudo_sh(&script))
        .await
        .map_err(|err| SecurityError::Other(format!("备份 {path} 失败: {err}")))?;
    // 兼容 README 中的固定备份名，失败不影响主流程。
    let _ = run(
        r,
        &sudo_sh(&format!(
            "cp -a {} {}.bak",
            shell_quote(path),
            shell_quote(path)
        )),
    )
    .await;
    Ok(backup)
}

pub async fn restore_file<R: Runner + ?Sized>(
    r: &R,
    backup: &str,
    path: &str,
) -> Result<(), SecurityError> {
    let script = format!("cp -a {} {}", shell_quote(backup), shell_quote(path));
    run(r, &sudo_sh(&script))
        .await
        .map(|_| ())
        .map_err(|err| SecurityError::Other(format!("从备份恢复 {path} 失败: {err}")))
}

pub async fn remove_file_root<R: Runner + ?Sized>(r: &R, path: &str) -> Result<(), SecurityError> {
    let script = format!("rm -f {}", shell_quote(path));
    run(r, &sudo_sh(&script))
        .await
        .map(|_| ())
        .map_err(|err| SecurityError::Other(format!("删除 {path} 失败: {err}")))
}
