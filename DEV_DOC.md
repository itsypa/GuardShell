# GuardShell 开发说明（DEV_DOC）

本文档记录 Rust 版本的实现结构、关键设计决策、与 Go 版本的对照、验证方式与已知限制，面向后续维护者。

## 1. 项目定位

GuardShell 是运行在**本机（Windows / macOS / Linux 桌面）**的 SSH 安全运维面板：
本机提供 Web 界面（桌面版用 WebView 承载），所有安全操作通过 SSH 在**目标 Linux 服务器**上执行。
目标机不需要安装 Agent，也不额外开放端口。

Go 实现已从工作区移除（保留在 Git 历史中），`src/` 与 `webui/` 是当前唯一实现；下文的 Go 路径仅作历史对照。

## 2. 运行与构建

```bash
cargo run                          # 桌面窗口（Windows 使用 WebView2）
cargo run -- --desktop false       # 改用默认浏览器
cargo run -- --no-browser          # 仅本地服务
cargo build --release              # target/release/guardshell[.exe]；Windows release 使用 GUI 子系统，不弹控制台
cargo test                         # 单元测试
cargo clippy --all-targets
```

命令行参数（clap）：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--addr` | `127.0.0.1:8787` | 监听地址，默认仅回环 |
| `--known-hosts` | `~/.ssh/known_hosts` | 主机指纹文件 |
| `--profiles` / `--audit` | 用户配置目录 | 连接配置 / 审计日志 |
| `--timeout` | `30` | 单条远端命令超时（秒） |
| `--idle-timeout` | `43200` | 空闲 SSH 连接回收（秒） |
| `--desktop` | `true` | 桌面窗口开关 |
| `--no-browser` | `false` | 不打开桌面窗口/浏览器 |
| `--allow-remote` | `false` | 允许非回环监听 |
| `--ui-dir` | 内嵌资源 | 开发时从目录加载前端 |

进程启动后会启动一个 60 秒周期的回收任务，关闭空闲超过 `idle-timeout` 的 SSH 连接。
桌面模式下 HTTP 服务运行在独立线程，窗口关闭即进程退出。

## 3. 模块结构（与 Go 对照）

| Rust | Go | 职责 |
| --- | --- | --- |
| `src/ssh/config.rs` | `internal/sshconn`（部分） | 连接配置、校验、指纹键（含口令哈希）、`~` 展开 |
| `src/ssh/known_hosts.rs` | `internal/sshconn/known_hosts.go` | 明文 known_hosts 解析/匹配/追加，SHA256 指纹，`@revoked` |
| `src/ssh/client.rs` | `internal/sshconn/client.go` | russh 握手、TOFU 校验、私钥/密码认证、会话建立 |
| `src/ssh/exec.rs` | `internal/sshconn/exec.go` | 单条命令执行、超时、stdout/stderr 合并、截断 |
| `src/ssh/manager.rs` | `internal/sshconn/manager.go` | 连接缓存、按指纹复用、空闲回收、断开 |
| `src/security/runner.rs` | `internal/security/runner.go` | Runner 抽象、SSH 执行实现、`sudo -n` 规则、`sh -c` 包装 |
| `src/security/validate.rs` | `internal/security/validate.go` | 主机/IP/端口/jail/参数的严格校验 |
| `src/security/sshd.rs` | `internal/security/sshd.go` | 端口、认证方式、sshd -T、重启、备份/回滚 |
| `src/security/fail2ban.rs` | `internal/security/fail2ban.go` | 状态、未安装时安装并启用、封禁/解封、参数、白名单、INI 合并 |
| `src/security/firewall.rs` | `internal/security/firewall.go` | firewalld/ufw/iptables 检测与规则管理 |
| `src/security/info.rs` | `internal/security/info.go` | 主机信息、sudo 探测、SSH 环境 |
| `src/security/metrics.rs` | 新增 | CPU/内存/存储/负载/运行时间采样 |
| `src/security/users.rs` | 新增 | 用户/用户组枚举、创建、改密、登录开关、编辑、删除 |
| `src/security/logins.rs` | 新增 | sshd 成功/失败登录日志（journalctl/auth.log） |
| `src/filemgr/mod.rs` | `internal/filemgr` | SFTP 列表/读写/上传下载/重命名/删除/路径清洗 |
| `src/store/mod.rs` | `internal/store` | 配置持久化（0600 原子写）、审计 JSONL |
| `src/store/settings.rs` | 新增 | 软件设置（主题/密度/默认页/指标间隔/系统账号显示）持久化与校验 |
| `src/store/secrets.rs` | 新增 | 服务器凭据（密码/私钥文本/口令）独立持久化，0600 原子写 |
| `src/server/mod.rs` | `internal/server` | Axum 路由、会话/CSRF/Host 校验、安全头、静态资源 |
| `src/ui/mod.rs` | `desktop_*.go` | wry + tao 桌面窗口 |
| `src/webui/mod.rs` | `ui/embed.go` | `include_dir!` 内嵌 `webui/` |
| `webui/` | `ui/` 静态资源 | 无框架 HTML/CSS/JS 前端；`static/vendor/` 内置 xterm.js（5.5.0）、addon-fit（0.10.0）与许可证 |

## 4. HTTP 层与安全模型

- 路由全部集中在 `src/server/mod.rs`（`/api/bootstrap`、`/api/connect`、`/api/connect/trust`、`/api/disconnect`、servers、profiles、settings、settings/reset、dashboard、metrics、ssh、ssh/logins、users、users/{add,password,login,update,delete,group}、fail2ban、fail2ban/install、firewall、terminal/ws（WebSocket）、terminal/run、terminal/stream、terminal/input、sftp、audit）。
- `bootstrap` 同时返回 `settings` 与 `paths`（profiles/audit/settings/knownHosts），连接页之前即可应用主题、密度与默认页面。
- 中间件顺序：Host 校验 → 安全响应头 → 会话 Cookie → 请求体上限。
- 会话：内存 `SessionStore`，随机 32 字节 sid 与 CSRF token，空闲 TTL 默认 12 小时；Cookie `HttpOnly; SameSite=Strict; Path=/`，HTTPS 场景可加 `Secure`。
- 所有非 GET 请求校验 `X-CSRF-Token`，失败返回 400 `CSRF 校验失败，请刷新页面后重试`。
- CSP：`default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self' ws:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`。
  样式允许内联是因为前端大量使用 `element.style` 做布局与进度显示；脚本仍只允许同源文件。
- `Host` 头只接受回环地址/本机名（`--allow-remote` 时放宽），防 DNS rebinding。
- 请求体上限 110 MiB（覆盖 100 MiB 上传 + multipart 开销）；所有响应带 `Cache-Control: no-store`。
- 连接/操作类接口使用 `tokio::time::timeout(operation_timeout)` 包裹远端操作。
- 传输层只监听回环；绑定非回环地址时必须显式 `--allow-remote`。

## 5. SSH 层

- `russh 0.66`（ring 后端，关闭默认 features），支持 rsa/ecdsa/ed25519、密码与加密私钥；`russh-sftp 4` 提供 SFTP。
- `ConnectConfig` 字段与 Go 版一致：host/port/user/password/keyPath/passphrase/trustNewHostKey；`fingerprint()` 用 host+port+user+keyPath+口令 SHA256 生成缓存键（不含口令明文）。
- 握手 handler 校验服务器主机密钥：
  - known_hosts 命中 → 必须完全一致，否则 `host_key_changed`；
  - 未命中且未勾选信任 → `unknown_host_key`，前端展示指纹并等待 `/api/connect/trust`；
  - 未命中且勾选信任 → 握手后写 known_hosts（认证失败也保留，符合 OpenSSH 习惯）。
- 主机匹配：逗号分隔模式、`*`/`?` glob、`!` 否定、`@revoked`；`[host]:port` 按主机部分匹配；`|1|` 哈希主机行跳过（无 HMAC key 无法匹配）。
- 认证顺序：私钥优先，失败后尝试密码（与 Go 版一致）；RSA 自动协商 `rsa-sha2-*`。
- 执行：`exec` 单命令（可向 stdin 写入，用于 `chpasswd`）、合并 stderr、2 秒轮询、超时杀进程、输出上限 128 KiB。
- 连接缓存：按指纹复用；`reap_idle` 每 60 秒回收；断开会发送 `disconnect` 并从缓存移除。

## 6. 安全操作层

- `Runner` 抽象：生产实现走 SSH，测试用队列式 `FakeRunner` 录制命令并返回桩结果；所有模块只依赖 trait，便于单测。
- `sudo -n` 规则与 Go 版一致：只对需要的命令加 sudo（如 systemctl、写 `/etc/ssh`、fail2ban-client、firewall-cmd、ufw、iptables、读取 `/etc/shadow` 等），且统一 `sh -c` 包装；`sudo -n` 失败时返回 `需要目标用户具备免密 sudo（NOPASSWD）` 类错误。
- sshd：
  - 读取 `/etc/ssh/sshd_config` 与 `sshd_config.d/*.conf`、`Include`；
  - `sshd -T` 成功时使用生效值，失败则回退配置解析并给出 warning（与 Go 文案一致）；
  - 修改端口：写主配置 `Port`、写 drop-in、`sshd -t` 校验、`systemctl daemon-reload`、按 socket 激活/普通服务重启，失败按反向顺序回滚；
  - 备份：写前把原文件复制为 `sshd_config.guardshell.<timestamp>.bak`，保留最近 20 份；
  - 关闭密码/公钥登录前做防锁死检查（另一种认证是否可用、`authorized_keys` 是否存在），`force` 可跳过。
- fail2ban：
  - 状态：`fail2ban-client status`、逐 jail `status <jail>`、`version`；
  - 封禁/解封：`fail2ban-client set <jail> banip/unbanip`，`unban-all` 遍历 jail；
  - 参数：`set <jail> <param> <value>`，参数白名单；
  - 白名单：写 `jail.local` 的 `ignoreip`，INI 合并保留注释/顺序，缺失键按排序插入；reload 失败恢复备份；
  - Docker 环境提示 `DOCKER_JAILS_HINT`。
- firewall：
  - 检测顺序 firewalld → ufw → iptables；
  - firewalld rich rule + `--permanent` + reload；ufw 编号规则插入/删除；iptables `-w 5 -I INPUT 1` + comment，幂等用 `-C`；
  - 规则列表解析 ufw 编号输出（手写字节扫描复刻 Go 正则）、firewalld rich rule、iptables `-S`；
  - 开放端口对三种后端分别处理，改后 reload/持久化。
- info：`uname`、`/etc/os-release`、`hostname`、`uptime`、`id`、`sudo -n true`、`SSH_CONNECTION`、`sshd -V`，字段与 Go 版一致。
- metrics：一条 `sh -c` 脚本读取两次 `/proc/stat`（间隔 0.3s）、`nproc`、`/proc/meminfo`、`/proc/loadavg`、`/proc/uptime`、`df -Pk /`；CPU 用 total/idle 差分（含 iowait），内存按 MemAvailable 口径，存储取根分区。
- users：`getent passwd` + `getent group` 合并主组名；`useradd -m -s -c -g` 创建、`chpasswd` 写密码（stdin）、`usermod -s /usr/sbin/nologin` 禁止登录、`userdel -r` 删除（系统用户需 `force`）；用户名/密码/组名严格校验，root 与系统用户禁止删除/禁登。
- logins：优先 `sudo -n journalctl -u ssh -u sshd`，失败回退用户 journalctl 与 `sudo tail /var/log/auth.log`；解析 `Accepted/Failed ... for USER from IP port`，倒序保留 100 条。

## 7. SFTP 文件管理

- 列表：`read_dir` + `metadata`，返回 name/path/isDir/size/mode/modTime；路径清洗拒绝对 `..` 越界与 NUL。
- 读取/编辑：上限 256 KiB 文本，二进制检测，超限/二进制只读；保存先写临时文件再 rename。
- 上传：multipart，单文件上限 100 MiB，覆盖需显式勾选；下载流式返回并设置 `Content-Disposition`。
- 重命名/删除/新建目录：拒绝 `/` 与空名；删除文件/目录分别处理。
- 所有 SFTP 操作复用缓存的 SSH 连接，按需建立 SFTP 会话。

## 8. 配置与审计

- 配置目录默认 `dirs::config_dir()/guardshell`，文件 `profiles.json`；Unix 上目录 0700、文件 0600；写入走同目录临时文件 + rename。
- 保存的配置不含密码；`fingerprint` 用于识别同一条配置（含口令哈希，避免同名不同口令互相覆盖）。
- 审计：`audit.log` 追加 JSONL，字段 `time/target/user/action/outcome`，界面读取最近 200 条倒序展示。
- 时间本地时区格式化，输出 `YYYY-MM-DD HH:MM:SS`。

## 9. 前端与桌面窗口

- `webui/index.html` 单页 + `static/app.js`（原生 JS，无构建步骤）+ `static/style.css`；终端额外加载 `static/vendor/xterm.css`、`xterm.js`、`addon-fit.js`（随 `include_dir!` 内嵌发布）。
- 深色主题参考 GMSSH（`D:\Program Files\GMSSH`）：深灰背景、紫色主色、卡片化布局、左侧固定导航。
- 启动台（连接前）：左侧栏固定“服务器 / 设置 / 关于”；服务器页仿极目「我的桌面」，卡片列表 + 搜索 + 分组筛选 + 添加/编辑/删除/连接；设置与关于无需连接即可访问。添加服务器弹窗默认用户名 `root`，底部按钮为 取消 / 保存 / 连接 / 保存并连接；直接连接已有服务器时只保留 取消 / 连接。
- 连接后：新增独立服务器标签（列表标签保留）；连接标签隐藏“服务器/设置/关于”，只显示管理分组（主机：总览；SSH：SSH 管理/用户管理/命令终端/审计日志；防火墙：Fail2ban/防火墙；文件：文件管理）；点“服务器”标签才显示工作台入口。关闭标签页或断开后回到服务器列表并收起管理分组。`S.tab` 记录当前工作区，`syncShell()` 统一控制标签、连接卡、工作台与管理导航显隐。
- 路由：`#/servers|settings|about|dashboard|ssh|users|fail2ban|firewall|sftp|terminal|audit`；连接框为覆盖式弹窗，路由切换用 `history.replaceState` 同步 hash。
- 服务器卡片显示名称、`user@host:port`、分组/备注、连接状态、密钥标记与 CPU/内存/存储指标；已保存凭据的主机在启动时由后端 `spawn_auto_connect` 自动连接，前端每 10 秒刷新 `/api/servers`。连接弹窗复用原连接表单；添加/编辑模式可保存凭据，保存并连接会先持久化再连接。点“管理”会激活已有会话并打开连接标签，不重复弹窗。
- 软件设置：主题（深色/浅色/跟随系统）、密度（舒适/紧凑）、默认打开页面、指标刷新间隔（5–60 秒）、用户列表是否显示系统账号；保存到 `settings.json`，`bootstrap` 时应用。浅色主题通过 `html.theme-light` 变量覆盖实现，密度通过 `body.density-compact` 缩小卡片/表格间距。
- 连接页按“添加机器”的信息架构：机器名称/分组/备注、Host/端口、用户名/已保存配置、密码或密钥（密钥文本 + 口令）、TOFU。密钥方式下可粘贴 OpenSSH/PEM 文本，也可“上传密钥文件”读取进 textarea；保存时将 password/keyText/passphrase 写入 `secrets.json`。已有凭据时点“连接”不发弹窗，直接带 `profileName` 复用凭据。添加服务器弹窗默认用户名 `root`，底部为 取消/保存/连接/保存并连接；连接已有服务器时只保留 取消/连接。
- 命令终端为常驻交互式 Shell：xterm.js 渲染 + `GET /api/terminal/ws`（WebSocket）。HTTP 层用 `session_middleware` 注入的会话查找 SSH 连接，校验 `Origin` 必须等于 `http://{Host}` 或 `https://{Host}`，按 `cols∈[20,400]`、`rows∈[5,200]` 调用 `Connection::open_shell`（`channel_open_session` → `request_pty("xterm-256color", cols, rows)` → `request_shell`）。服务端 `terminal_socket` 循环把 SSH `Data`/`ExtendedData` 以二进制帧发给浏览器，浏览器输入以 JSON `{"type":"input","data":...}`（≤16 KiB）写入 channel，`{"type":"resize","cols","rows"}` 调 `window_change`；Shell 退出/连接断开时关闭 WS 并写审计 `terminal.session`（成功/异常，目标=连接地址）。前端 `loadTerminal()` 创建 `Terminal` + `FitAddon`，通过 `FitAddon`/`ResizeObserver` 自适应并把行列同步给远端（`stty size` 一致），`onData` 发送 input，二进制帧直接 `term.write(Uint8Array)`；支持 ANSI 颜色/光标/全屏程序（alternate screen，top/vim/htop 等）、交互确认/密码（由远端 PTY 关闭回显）、Tab 补全、↑↓ 历史、Ctrl+C/Ctrl+D、鼠标选择、Ctrl+Shift+C/V 复制粘贴与“清空”按钮；页面切换或断开时 `closeTerminal()` 关闭 WS、ResizeObserver 并 `dispose`。CSP 已允许 `ws:` 同源连接；xterm 来自本地 vendor，无 CDN/外网请求。
- 旧终端接口保留：`POST /api/terminal/run`、`POST /api/terminal/stream`（NDJSON：`start`/`data`/`truncated`/`error`/`done`，600 秒超时）与 `POST /api/terminal/input`（CSRF、≤16 KiB，会话表 `AppState.term_inputs`，响应体 `TerminalInputGuard` 清理）；`ssh::exec::run_command_stream` 仍负责单命令/流式命令，供旧接口使用；前端已不再调用。
- Fail2ban Docker 修复：检测 `DOCKER-USER` 链存在时提示，`POST /api/fail2ban/docker-fix` 写入 `/etc/fail2ban/jail.d/guardshell-docker.local`（`banaction`/`banaction_allports` 指向 `DOCKER-USER`），`fail2ban-client -t` 校验失败回滚并重启服务；状态返回 `dockerFixed`，修复后按钮消失。
- 防火墙持久化：iptables 后端检测 `netfilter-persistent`、`/etc/iptables`、`/etc/sysconfig/iptables`；缺失时返回 `persistReady=false` 并给出警告，`POST /api/firewall/persist` 自动安装 `iptables-persistent`（Debian）或 `iptables-services`（RHEL），再执行持久化保存。
- 总览顶部主机卡（仿极目机器卡：主机名/连接/CPU/内存/存储进度条）每 8 秒刷新，页面切换时停止定时器；`navigate` 使用自增 epoch 丢弃已离开页面的延迟渲染，避免旧请求覆盖新页面。
- 统一 `api()` 封装：自动带 CSRF、401 时提示重连、错误 toast；`withBusy` 防止重复提交；确认框/输入框用自定义 modal（不依赖 `window.confirm` 之外的原生 dialog，兼容 WebView）。
- 桌面窗口：`tao` 创建无边框窗口（`with_decorations(false)`），`wry` 构建 WebView2；顶部 `titlebar` 通过 `-webkit-app-region: drag` 拖动，按钮经 `window.ipc.postMessage` 调用 `src/ui/mod.rs::window_action`（最小化/最大化/关闭/拖动）。构建后补回 `WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU` 保留系统缩放/吸附，并设置 `DWMWA_USE_IMMERSIVE_DARK_MODE` 与圆角。CSP 会阻止注入脚本，桌面标识由 `app.js` 检测 `window.chrome.webview` 兜底添加 `html.desktop`。显式 `with_bounds` 并在 `Resized` 时 `set_bounds`。
- 关闭窗口退出进程；WebView 数据目录在 `dirs::data_dir()/guardshell/webview`。
- `Manager::connect` 在探测已缓存连接前先释放连接表锁（`let existing = { lock.get... }`），避免并发请求在 `is_alive()` 期间死锁；此问题由 Playwright 并发连接回归发现。

## 10. 与 Go 版的保真对照

已逐项对齐：命令字符串、`sudo` 规则、校验规则与错误文案、sshd 回滚顺序、fail2ban INI 合并语义、防火墙三类后端行为、SFTP 限制、配置/审计文件格式、TOFU 流程、HTTP 路径与 JSON 字段（camelCase）。

有意偏差：

1. UI 从 Fyne 自绘改为 WebView + HTML（按参考 GMSSH 的视觉）；交互与信息架构保持一致。
2. SSH 库从 goph 改为 russh；算法集合由 russh features 决定（ring），不支持 Go 版的全部旧算法（如 ssh-dss）。
3. 桌面窗口用 WebView2/WKWebView 取代 Fyne/OpenGL，不再需要 CGO 与 gcc。
4. `FirewallKind` 使用 Rust enum，序列化为同样的字符串。
5. 端口类型 `u16`（仍先经 `validate_port` 校验）。
6. ufw 行解析为手写扫描器，行尾多余空白比 Go 正则略宽松。
7. 前端资源默认 `include_dir!` 内嵌；新增 `--ui-dir` 便于开发调试（Go 版用 `go:embed`）。
8. 新增 Go 版没有的“用户管理”（用户/组增删改、登录开关）、“SSH 登录日志”、“软件设置”，并新增总览 CPU/内存/存储指标；均为参考 GMSSH 视觉与交互的增量能力。

## 11. 验证记录

- `cargo test`：70 个单元测试通过（路径清洗、大小格式化、校验、sshd 指令/备份/回滚、fail2ban INI/Jail 解析、fail2ban 安装流程与包管理器识别、ignoreip 输出解析、firewall 三类后端命令与规则解析、known_hosts 匹配、store 读写与审计顺序、软件设置校验、终端流式 UTF-8 跨分片解码）。
- `cargo clippy --all-targets`：0 warning。
- Mock API 渲染：全部 8 个页面通过，0 console error。
- 真实 E2E（WSL Ubuntu 24.04 的 sshd）：
  - TOFU 首次连接 → 指纹确认 → 连接成功；
  - 总览主机卡与 CPU/内存/存储指标、8 秒刷新正常；dashboard/ssh/fail2ban/firewall 数据正确；
  - 用户管理：列表、搜索、添加用户、改密、编辑描述/组、禁用与恢复登录、删除、新建用户组全部成功；
  - SSH 登录日志读取到成功事件并正确解析用户/IP/方式/时间；
  - SFTP 列表、新建目录、上传、编辑保存、重命名、下载、删除全部成功；
  - 终端（xterm.js + WebSocket，WSL sshd）：`cd /tmp`/`export GSVAR=abc` 后 Shell 状态跨命令保留（`PWD=/tmp VAR=abc`）；ANSI 颜色正常；`read -p` 提示期间输入 `yes` 返回 `GOT:yes`；`read -s -p` 不回显敏感输入且正确读取；`sleep 30` 中 `Ctrl+C` 立即回提示符并继续执行后续命令；`cat` 中输入 `hello-cat`、`Ctrl+D` 结束并返回；Tab 补全 `echo `；`tput smcup` 进入 alternate screen 后正常返回 normal，`top` 正常显示进程列表并按 q 退出；终端随窗口 resize 从 137×41 调到 110×29 且 `stty size` 同步；清空后仅保留提示符行；离开终端再返回会重建会话；无 console error；
  - 软件设置：深色/浅色、舒适/紧凑即时生效；默认页面在下次连接时生效；隐藏系统账号后用户列表从 30 行过滤到 4 行并显示“显示 4 / 共 30”；恢复默认后回到深色/舒适/总览/8 秒；
  - 桌面窗口启动、页面加载、窗口缩放后 WebView 正确铺满；
  - 启动台：左侧仅 服务器/设置/关于，添加框默认 root 且 4 个按钮，保存并连接成功生成配置；
  - 连接后打开独立服务器标签（不显示工作台）；点“服务器”标签才显示 服务器/设置/关于，再点连接标签恢复管理导航；点 × 关闭并断开，管理导航隐藏；
  - 无边框窗口：标题栏拖动、双击最大化/还原、右上角最小化/最大化/关闭；补 WS_THICKFRAME 后边缘可缩放；浅色主题下标题栏/标签栏同步变色；
  - Fail2ban Docker 修复按钮写入 DOCKER-USER 动作并重启服务；防火墙 iptables 持久化安装并保存规则。
  - 凭据保存：密码服务器“保存并连接”后关闭标签，再次连接不弹窗；密钥服务器上传文件、保存并连接、关闭后再次连接不弹窗；重启服务后两张卡片自动连接并显示 CPU/内存/存储指标。
  - `secrets.json` 中密码/私钥文本可读，权限在 Unix 为 0600；不在 profiles/审计/前端存储中出现。凭据只在本机用于 SSH 认证，不通过 SFTP/命令写入目标服务器。

## 12. 已知限制

- 目标机需要可用的 `sudo -n` 才能执行加固操作；无 sudo 时只读展示并提示。
- 保存的密码/私钥以明文存放在当前用户私有目录的 `secrets.json`；没有接入 Windows DPAPI / macOS Keychain。Windows 下依赖用户目录 ACL，Unix 下为 0600。
- 仅支持明文 known_hosts（`|1|` 哈希行无法匹配），不支持证书主机行。
- 不处理 SSH 证书认证、FIDO/安全密钥、键盘交互认证。
- Fail2ban 只管理 `jail.local` 中的 `ignoreip`，不解析发行版 include 链的全部语义。
- 防火墙规则解析覆盖常见格式，复杂 nftables 直接规则未纳入。
- 前端无框架、无打包步骤，代码量集中在 `app.js`；后续可拆分模块。
- 未做多用户/多会话隔离：本工具假设单用户本机使用，会话共享同一进程状态。
- 用户管理需要目标用户具备免密 sudo（创建/改密/删除/禁登）；系统用户不提供删除入口。
- 登录日志依赖目标机 journald 或 `/var/log/auth.log` 的读取权限；无权限时界面提示为空而非报错。
- 终端每个连接标签一个交互式 Shell，页面切换、刷新或断开即销毁 PTY；不提供 tmux/screen 级别的会话保持，也未做多标签 Shell 会话。
