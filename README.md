# GuardShell

本地运行的 SSH 安全运维面板：本机打开界面，通过 SSH 在目标 Linux 服务器上完成 SSH 加固、Fail2ban、防火墙与文件管理。目标机不安装 Agent，也不新增监听端口。

本仓库当前版本使用 **Rust** 实现。

## 功能

| 模块 | 能力 |
| --- | --- |
| 服务器 | 仿极目「我的桌面」的服务器启动台：卡片列表、搜索、分组筛选、添加/编辑/删除；已保存凭据的服务器启动后自动连接，卡片显示 CPU / 内存 / 存储占用，可一键进入管理 |
| 连接 | 机器名称 / 分组 / 备注、密码 / 私钥文本（粘贴或上传文件）/ passphrase；保存凭据后再次连接无需输入；TOFU 主机指纹确认；known_hosts 管理；连接缓存与空闲回收 |
| 总览 | 主机卡（主机名、连接、CPU / 内存 / 存储占用与进度条，8 秒自动刷新）、主机信息、SSH 状态、Fail2ban、防火墙、sudo 可用性一屏汇总 |
| SSH 管理 | 查看/修改端口、密码与公钥登录开关、重启 sshd、配置备份与回滚、SSH 登录日志 |
| 用户管理 | 用户/用户组列表、搜索、添加用户、改密、编辑描述与组、禁用/恢复 SSH 登录、删除用户、新建用户组 |
| Fail2ban | 未安装时提供“安装并启用”（自动识别 apt/dnf/yum/zypper/apk 并启动服务）；状态与 jail 列表、封禁/解封、解封全部、参数调整、白名单增删；Docker 环境可一键把封禁动作切到 DOCKER-USER 链 |
| 防火墙 | 识别 firewalld / ufw / iptables；封禁/放行 IP、开放端口、规则列表；iptables 可安装 persistent 组件并保存当前规则，避免重启丢失 |
| 文件管理 | SFTP 浏览、上传、下载、在线编辑、重命名、删除、新建目录 |
| 命令终端 | 基于 xterm.js + WebSocket 的常驻交互式 Shell（SSH PTY，xterm-256color）：完整 ANSI 颜色、光标与全屏程序（top/vim/htop 等）、交互确认与密码输入、Tab 补全、↑↓ 历史、Ctrl+C/Ctrl+D、窗口自适应（同步 stty 行列）、复制粘贴、清空；支持中文输入 |
| 审计日志 | 所有敏感操作落盘，界面可查最近记录 |
| 设置 | 打开软件即可使用：深色/浅色/跟随系统、舒适/紧凑密度、默认打开页面、指标刷新间隔、是否显示系统账号 |
| 关于 | 版本、技术栈、安全模型、本机数据路径 |

## 快速开始

要求 Rust 1.89+。Windows 桌面窗口依赖系统 WebView2（Win10/11 自带）。

```bash
cargo run                 # 打开桌面窗口
cargo run -- --desktop false   # 改用默认浏览器访问
cargo run -- --no-browser      # 只启动本地服务（调试用）
cargo build --release          # 产物 target/release/guardshell(.exe)
```

常用参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--addr` | `127.0.0.1:8787` | 监听地址，默认仅回环 |
| `--known-hosts` | `~/.ssh/known_hosts` | 主机指纹文件 |
| `--profiles` / `--audit` | 用户配置目录 | 连接配置 / 审计日志路径 |
| `--timeout` | `30` | 单条远端命令超时（秒） |
| `--idle-timeout` | `43200` | 空闲 SSH 连接回收（秒） |
| `--desktop` | `true` | 是否打开桌面窗口 |
| `--no-browser` | `false` | 不打开桌面窗口/浏览器 |
| `--allow-remote` | `false` | 允许监听非回环地址（不推荐） |
| `--ui-dir` | 内嵌资源 | 开发时从目录加载前端 |

## 使用方式

1. 打开软件后为无边框窗口：顶部 44px 标题栏可拖动、双击最大化/还原，右侧提供最小化/最大化/关闭；左侧栏固定为 **服务器 / 设置 / 关于**。服务器页对应极目「我的桌面」：卡片展示已保存主机，可搜索、按分组筛选、添加、编辑、删除。启动时会用已保存凭据自动连接这些主机，卡片直接显示 CPU / 内存 / 存储占用和连接状态。
2. 点击「＋ 添加服务器」打开添加框，默认用户名为 `root`，底部提供 **取消 / 保存 / 连接 / 保存并连接** 四个按钮；点击卡片「连接」则只保留取消/连接。首次连接显示公钥指纹，核对后“信任并连接”才写入 known_hosts。
3. 连接成功后打开独立服务器标签；该标签只显示管理模块（主机 / SSH / 防火墙 / 文件），点「服务器」标签才显示服务器 / 设置 / 关于。卡片上的「管理」会直接进入同一连接的管理页，不重复弹窗。关闭标签页 × 或点「断开」回到服务器列表，管理模块自动收起。
4. 设置与关于在连接前即可访问；设置保存到 `settings.json`，主题与密度立即生效。
5. 密钥方式下可直接粘贴 OpenSSH / PEM 私钥，或点「上传密钥文件」读取到文本框；保存后再次连接无需重新粘贴。
6. 需要 root 的操作（改 sshd、Fail2ban、防火墙）通过远端 `sudo -n` 执行，因此要求目标用户具备免密 sudo；界面会明确提示 sudo 不可用。

## 安全设计

- 默认只监听回环地址，并校验 `Host` 头，拒绝 DNS rebinding。
- 会话 Cookie `HttpOnly + SameSite=Strict`；所有写操作校验 `X-CSRF-Token`。
- 严格 CSP（脚本仅同源，样式允许内联）、`frame-ancestors 'none'`、`X-Frame-Options: DENY`、`no-store`。
- 勾选“保存并连接”或“保存”后，密码 / 私钥 / 口令写入应用私有目录的 `secrets.json`（Unix 0600，Windows 依赖当前用户 ACL），不会写入 profiles.json、审计日志或前端存储；不使用 DPAPI 等系统密钥环。
- 启动时的自动连接只使用上述本地凭据，失败不会阻塞界面，卡片会显示未连接状态。
- 远端命令统一走 `sudo -n` 且带超时；SFTP 上传/编辑有大小上限，路径做穿越校验。
- 审计日志记录时间、动作、目标、用户与结果。

## 项目结构

```
src/
  main.rs / cli.rs        启动、参数、桌面/浏览器选择
  ssh/                    russh 连接、TOFU、known_hosts、exec、连接管理
  security/               runner + sudo 规则；sshd / fail2ban / firewall / info
  filemgr/                SFTP 列表、读写、上传下载、重命名删除
  server/                 Axum 路由、会话/CSRF/Host 校验、安全响应头
  store/                  连接配置、凭据（secrets.json, 0600）、软件设置与审计日志
  webui/                  内嵌前端资源（include_dir）
  ui/                     wry + tao 桌面窗口
webui/                    前端源码（HTML/CSS/JS，无框架；vendor/ 内置 xterm.js 与 fit addon）
```

## 开发与验证

```bash
cargo test          # 单元测试（校验、sshd/fail2ban/firewall 解析与流程）
cargo clippy --all-targets
```

真实环境验证：使用 WSL Ubuntu 的 sshd 完成过完整 E2E（TOFU、全部页面、主机卡 CPU/内存/存储指标、Fail2ban 未安装→安装并启用→停止后启动并启用、用户增删改密/禁用、SSH 登录日志、改端口/认证、防火墙、SFTP 上传下载编辑、终端命令、审计），并对 Mock 数据做了全部页面的渲染检查。

## 从 Go 版本迁移

Rust 版本已逐模块移植 Go 实现的命令、校验、错误文案与回滚顺序。Go 源码与旧二进制已从工作区移除，历史版本可在 Git 中查看；模块对照、差异与已知限制见 [DEV_DOC.md](DEV_DOC.md)。
