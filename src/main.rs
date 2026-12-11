//! GuardShell 入口：解析参数、准备目录、启动本地服务，并按模式打开桌面窗口或浏览器。
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::time::Duration;

use tracing_subscriber::EnvFilter;

use guardshell::cli::Cli;
use guardshell::server::{Server, ServerOptions};
use guardshell::VERSION;

fn main() -> anyhow::Result<()> {
    init_tracing();
    let cli = Cli::parse_args();

    let known_hosts = cli
        .known_hosts
        .as_deref()
        .map(expand_path)
        .unwrap_or_else(guardshell::ssh::known_hosts::default_path);
    prepare_known_hosts(&known_hosts)?;

    let mut opts = ServerOptions::new(cli.addr.clone(), VERSION);
    opts.known_hosts_path = known_hosts.clone();
    opts.operation_timeout = Duration::from_secs(cli.timeout.max(1));
    opts.idle_timeout = Duration::from_secs(cli.idle_timeout.max(60));
    opts.allow_remote = cli.allow_remote;
    opts.profiles_path = cli.profiles.as_deref().map(expand_path);
    opts.audit_path = cli.audit.as_deref().map(expand_path);
    opts.ui_dir = cli.ui_dir.as_deref().map(expand_path);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_name("guardshell")
        .enable_all()
        .build()?;
    let server = runtime.block_on(Server::bind(opts))?;
    let url = server.url();

    // 连接空闲回收：每 60 秒扫描一次，超过 idle_timeout 的连接被关闭。
    let manager = server.state.manager.clone();
    runtime.spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(60));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            manager.reap_idle().await;
        }
    });

    println!("GuardShell {VERSION}");
    println!("本地控制台: {url}");
    println!("known_hosts: {}", known_hosts.display());
    println!("连接配置: {}", opts_profiles_hint(&server.state.opts));
    println!("审计日志: {}", server.state.audit.path().display());

    if cli.desktop && !cli.no_browser {
        std::thread::Builder::new()
            .name("guardshell-http".into())
            .spawn(move || {
                if let Err(err) = runtime.block_on(server.serve()) {
                    eprintln!("Web 服务退出: {err}");
                }
            })?;
        match guardshell::ui::run_window(&url) {
            Ok(()) => {}
            Err(err) => {
                eprintln!("桌面窗口启动失败: {err}");
                eprintln!("已改用默认浏览器；关闭本窗口后按回车退出。");
                let _ = open::that(&url);
                wait_for_enter();
            }
        }
        return Ok(());
    }

    if !cli.no_browser {
        let _ = open::that(&url);
    }
    println!("按 Ctrl+C 退出。");

    runtime.block_on(async move {
        tokio::select! {
            result = server.serve() => result,
            _ = tokio::signal::ctrl_c() => Ok(()),
        }
    })?;
    Ok(())
}

fn opts_profiles_hint(opts: &ServerOptions) -> String {
    match &opts.profiles_path {
        Some(path) => path.display().to_string(),
        None => "默认用户配置目录/guardshell/profiles.json".into(),
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("guardshell=info,warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}

/// 支持 `~/x` 与 `~\x` 形式的家目录展开；其余原样返回。
fn expand_path(input: &str) -> PathBuf {
    if let Some(rest) = input
        .strip_prefix("~/")
        .or_else(|| input.strip_prefix("~\\"))
    {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(input)
}

/// 确保 known_hosts 的父目录存在，并在 Unix 上收紧为 0700。
fn prepare_known_hosts(path: &std::path::Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    Ok(())
}

fn wait_for_enter() {
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}
