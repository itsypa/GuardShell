use clap::Parser;

#[derive(Parser, Debug, Clone)]
#[command(name = "guardshell", version = crate::VERSION, about = "GuardShell - SSH 安全运维面板")]
pub struct Cli {
    /// HTTP 监听地址
    #[arg(long, default_value = "127.0.0.1:8787")]
    pub addr: String,

    /// known_hosts 路径（默认 ~/.ssh/known_hosts）
    #[arg(long)]
    pub known_hosts: Option<String>,

    /// 连接配置保存路径（默认用户配置目录）
    #[arg(long)]
    pub profiles: Option<String>,

    /// 审计日志路径（默认用户配置目录）
    #[arg(long)]
    pub audit: Option<String>,

    /// 单条远端命令超时时间（秒）
    #[arg(long, default_value_t = 30)]
    pub timeout: u64,

    /// 缓存 SSH 连接的空闲回收时间（秒）
    #[arg(long, default_value_t = 12 * 60 * 60)]
    pub idle_timeout: u64,

    /// 仅启动本地服务，不打开桌面窗口或浏览器
    #[arg(long)]
    pub no_browser: bool,

    /// 使用桌面窗口；关闭后改用默认浏览器
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub desktop: bool,

    /// 允许监听非回环地址（不推荐）
    #[arg(long)]
    pub allow_remote: bool,

    /// 前端静态资源目录（开发用；默认使用内嵌资源）
    #[arg(long)]
    pub ui_dir: Option<String>,
}

impl Cli {
    pub fn parse_args() -> Self {
        Self::parse()
    }
}
