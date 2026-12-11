# GuardShell 开发说明（DEV_DOC）

本文档记录 GuardShell 的实现结构、关键设计决策、验证方式与已知限制，面向后续维护者。

## 1. 项目定位

GuardShell 是运行在**本机（Windows / macOS / Linux 桌面）**的 SSH 安全运维面板：
本机浏览器提供界面，所有安全操作通过 SSH 在**目标 Linux 服务器**上执行。
目标机不需要安装 Agent，也不额外开放端口。

## 2. 运行与构建

```bash
# 直接运行（默认打开自绘桌面窗口）
go run .
go run . -addr 127.0.0.1:8899
go run . -desktop=false        # 不打开桌面窗口，改用浏览器访问 Web 界面
go run . -no-browser           # 仅启动本地服务（自测/调试用）

# 构建（版本号通过 ldflags 注入；-H=windowsgui 让桌面版不显示控制台窗口）
go build -ldflags "-X main.version=1.0.0 -H=windowsgui" -o guardshell.exe .
```

> 桌面窗口基于 Fyne 自绘，需要 CGO 与 gcc（Windows 建议 MinGW-w64，本机为
> `C:\Users\itsypa\tools\mingw64\bin`）；首次构建会编译 OpenGL 相关依赖，耗时较长。
> 纯 Web 模式可不依赖 gcc 构建（不含桌面包，请只构建主包）：`CGO_ENABLED=0 go build -o guardshell-web.exe .`。

命令行参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-addr` | `127.0.0.1:8787` | 监听地址，默认仅本机 |
| `-known-hosts` | 用户配置目录 `guardshell/known_hosts` | 主机指纹文件 |
| `-profiles` / `-audit` | 用户配置目录 | 连接配置 / 审计日志 |
| `-timeout` | `30s` | 单条远端命令超时 |
| `-idle-timeout` | `12h` | 缓存 SSH 连接的空闲回收时间 |
| `-desktop` | `true` | 打开自绘桌面窗口（Fyne）；`-desktop=false` 时用浏览器访问 Web 界面 |
| `-no-browser` | `false` | 仅启动本地服务，不打开桌面窗口或浏览器 |
| `-allow-remote` | `false` | 允许监听非回环地址（默认拒绝） |
| `-version` | — | 打印版本后退出 |

## 3. 目录结构与职责

```
main.go                     入口：参数解析、监听、优雅退出、打开浏览器
internal/sshconn/
  client.go                 Config 校验/归一化、goph 客户端构造
  manager.go                连接缓存、复用、空闲回收、并发互斥
  knownhosts.go             TOFU 主机密钥校验、指纹展示、known_hosts 读写
  executor.go               单连接命令执行（超时、输出合并）
  sftp.go                   SFTP 目录列表、文本预览、二进制识别
internal/security/
  runner.go                 Runner 接口与结果结构（统一 sudo 执行入口）
  sshd.go                   sshd 状态探测、配置改写、端口变更（含回滚）
  fail2ban.go               fail2ban 状态、封禁/解封、白名单、参数（改后验证）
  firewall.go               firewalld → ufw → iptables 适配、封禁/放行
  info.go                   主机信息汇总
  validate.go               端口 / IP / 网段 / jail / 参数白名单校验
internal/filemgr/
  filemgr.go                远程目录列表、符号链接识别、文本/二进制预览（只读）
  ops.go                    上传、下载、重命名、删除、新建目录、在线保存（原子替换）
ui/
  server.go                 HTTP 路由、会话、CSRF、Host 校验、安全响应头、审计
  handlers.go               连接、总览、SSH、fail2ban、防火墙页面
  handlers_security.go      端口/认证/重启/恢复、封禁/放行、参数/白名单、终端执行、审计
  handlers_sftp.go          SFTP 页面、预览、上传/下载/重命名/删除/新建目录/在线编辑
  store.go                  profiles.json（不保存密码）与 audit.log
  template_funcs.go         模板辅助函数
  templates/*.html          base + 8 个页面模板
  static/style.css, app.js  桌面式样式、时钟与前端交互（确认对话框、防重复提交）
internal/nativeui/          自绘桌面端（Fyne 2.6，独立于 Web 界面）
  app.go                    应用外壳：顶栏、分组导航、时钟、页面切换、通用对话框
  theme.go                  暗色主题、中文字体（simhei.ttf）、控件尺寸
  state.go                  连接管理器、profiles.json、audit.log、humanSize
  state_test.go             配置存储 / 审计日志 / 大小格式化的单元测试
  page_connect.go           连接页（TOFU 指纹确认、配置保存/载入）
  page_dashboard.go         总览（主机/SSH/防火墙/Fail2ban 四卡片）
  page_ssh.go               加固（端口修改、密码/公钥登录、重启）
  page_fail2ban.go          封禁（jail 状态、封禁/解封、白名单）
  page_firewall.go          防火墙（规则、封禁/放行、放行端口）
  page_audit.go             审计（最近 200 条）
  page_terminal.go          终端（单条命令执行器）
  page_files.go             SFTP 文件管理（导航/上传/下载/重命名/删除/新建/编辑）
  widgets.go                卡片、标签、横幅、结果步骤等自绘通用部件
```

## 4. 关键设计决策

### 4.1 安全边界

- **只监听回环地址**：`-addr` 非回环且未指定 `-allow-remote` 时直接拒绝启动。
- **会话 Cookie**：`HttpOnly`、`SameSite=Lax`、内存态会话、30 分钟 TTL。
- **CSRF**：所有 POST 表单携带会话级 token，`subtle.ConstantTimeCompare` 比较；失败只回闪提示、不执行动作。
- **Host 校验**：拒绝非 `localhost` / `127.0.0.1` / `[::1]` 的 Host 头（防 DNS 重绑定）。
- **输入白名单**：端口、IP/CIDR、jail 名、fail2ban 参数名与取值全部在进入 shell 前校验；命令拼接使用 `sh -c '...'` 单引号包裹 + 单引号转义。
- **sudo -n**：从不交互式提权；无免密 sudo 时给出明确提示（`SudoReason`）。
- **不落盘/不记录敏感信息**：密码与私钥口令只存在内存；`profiles.json` 只存 host/port/user/keyPath；审计日志只记动作、目标、结果。
- **写文件不 echo 密码**：远端配置写入使用 base64 + `tee`，避免密码/内容出现在进程参数与 shell 历史。

### 4.2 SSH 连接与主机指纹（TOFU）

- 首次连接返回 `UnknownHostKeyError`，UI 展示 `SHA256` 指纹与密钥类型，用户确认后以 `TrustNewHostKey=true` 重试，指纹写入独立的 `known_hosts`（不与系统 `~/.ssh/known_hosts` 混用）。
- 已保存指纹与远端不一致时返回 `HostKeyMismatchError` 并**拒绝连接**，不做自动覆盖。
- 连接按 `host+port+user+keypath+密码摘要+known_hosts` 缓存；空闲超时由后台协程回收。
- 注意：`Manager.Connect` 必须**先套用 `ManagerOptions.KnownHostsPath` 再归一化**，否则 `Config.Normalized()` 会先填默认路径，导致注入的 known_hosts 失效（已由测试覆盖）。

### 4.3 sshd 配置修改

- `sshd` 对多数指令采用**首次出现生效**；改写时只改 Match 之前的首个全局指令，重复项注释为 `# GuardShell: 已注释重复的 ...`。
- 修改前在原目录备份为 `sshd_config.guardshell-<时间戳>.bak`，`sshd -t` 失败自动恢复；恢复默认配置使用最早一份备份。
- 改后执行 `sshd -T` 复核生效值；与期望不符则回滚并报错。
- 兼容 `ssh.service` 与 systemd 套接字激活（Ubuntu 24.04 默认使用 `ssh.socket`）。socket 模式下改端口会写 `/etc/systemd/system/ssh.socket.d/guardshell.conf`（`ListenStream=` 重置后追加新端口），先 `systemctl stop ssh.service` 再 `systemctl restart ssh.socket`，由下一次连接重新激活 sshd；`sshd -t` 前会确保 `/run/sshd` 存在（服务停止后该目录会被清理）。已有会话因 `KillMode=process` 通常保持，但新连接必须使用新端口。
- 端口变更顺序：与当前端口相同则幂等返回；若新端口已被 `ss/netstat` 检测到监听则拒绝 → 防火墙自动放行新端口（firewalld/ufw/iptables，尽力而为；失败给出醒目警告）→ 写配置 → `sshd -t` → 重启/`daemon-reload`（socket 模式见上）→ 以 `ss` 校验新端口监听；**失败自动回滚配置、socket 覆盖与防火墙规则**。关闭密码登录时提示保留当前会话并用密钥新开会话验证。

### 4.4 fail2ban

- 只允许 `maxretry` / `bantime` / `findtime` 三个参数，值经正则校验（支持 `600`、`1h`、`-1`）。
- 参数写入 `jail.local` 的对应节（`mergeINISection` 保留注释与其他节），节不存在则追加；随后 `fail2ban-client reload` 并**回读参数**验证，不符则还原。
- 白名单按 jail 的 `ignoreip` 汇总展示；新增前若检测到 CIDR 包含 SSH 客户端所在 IP，需在表单勾选 `force` 确认。
- 封禁/解封调用 `fail2ban-client set <jail> banip/unbanip`；对“已在封禁列表”的重复操作视为幂等成功。

### 4.5 防火墙

- 按 `firewalld → ufw → iptables` 探测，只操作单一后端；所有规则变更后 `--permanent` 或持久化提示。
- 封禁前检查目标是否包含当前 SSH 客户端 IP，命中则要求 `force`（默认拒绝，避免自锁）。
- 重复封禁/放行按幂等处理；未安装防火墙时返回明确的安装提示，而不是静默失败。

### 4.6 页面与交互

- 未连接时只显示“连接页”，所有操作页 303 跳回首页；已连接时访问首页自动跳转总览；审计页为只读，可直接访问。
- TOFU 确认按钮使用 `trust_action=confirm_trust/cancel_trust`（同时兼容旧字段名）；确认时复用服务端暂存的凭据，密码不会再次经过 HTML。
- 所有写操作带 `data-confirm`，由 `app.js` 弹出原生 `<dialog>` 确认；服务端不依赖前端校验。
- 模板全部 `html/template` 自动转义；`static` 通过 `embed.FS` 打包进单文件程序。
- `GET /{$}` 精确匹配根路径，未知路径返回 404；`/favicon.ico` 返回 204。
- 界面采用桌面式布局（参考 GMSSH 的交互形态，未复用其代码/资源）：左侧 Dock 图标导航、窗口式卡片、顶部时钟、连接状态胶囊；未连接时显示单窗口连接页。窄屏下 Dock 转为横向图标条。
- 左侧 Dock 按功能分组：**主机**（总览）、**SSH**（加固 / 终端 / 审计）、**防火墙**（防火墙 / 封禁）、**文件**（SFTP 文件管理）；当前页高亮，未连接时入口指回连接页并提示“尚未连接服务器”。
- 桌面窗口为 Fyne 自绘界面（`internal/nativeui`），与 Web 版共用同一后端服务；`-desktop=false` 可切回浏览器界面。关闭窗口即退出程序，`Ctrl+C` 同样干净退出。

### 4.7 文件管理（SFTP）

- 只通过已建立的 SSH 连接打开 SFTP 子系统，不额外落盘、不复用系统 sftp 客户端。
- 路径必须为绝对路径（`CleanRemotePath`：拒绝 NUL、`path.Clean`，兼容 Windows 盘符测试环境）；新建/重命名只接受单段名称，禁止 `/`、`.`、`..`，防止路径穿越。
- 上传：`http.MaxBytesReader` 限制请求体，服务端再以 `io.LimitReader` 硬限制 100 MiB；先写同目录临时文件、保留原权限，再原子替换（优先 `posix-rename`，Windows 服务端退化为删除后重命名）；目标存在且未勾选覆盖返回明确错误。
- 在线编辑：仅允许 ≤256 KiB 且不含 NUL 的文本；写临时文件后原子替换并保留权限；下载为流式响应并带 `Content-Disposition`。
- 删除目录必须显式勾选“递归删除”，且拒绝删除 `/`；符号链接按链接本身处理（`Lstat`），不会递归进入。
- 所有写操作均校验 CSRF、写入审计（`sftp.upload/download/rename/delete/mkdir/save`），并带 `data-confirm` 二次确认。

### 4.8 桌面模式（Fyne 自绘）

- 默认以 Fyne（`fyne.io/fyne/v2` v2.6.3）自绘原生窗口运行，不依赖 WebView2/浏览器内核；界面元素全部由 Go 绘制，窗口内直接调用后端服务，不再经过 HTTP。
- `main.go` 在 `-desktop` 时调用 `nativeui.Run`；`internal/nativeui` 负责顶栏、左侧分组导航（主机 / SSH / 防火墙 / 文件）、页面切换、对话框与主题；后端复用 `internal/sshconn`、`internal/security`、`internal/filemgr` 与 `ui.Profile`。
- 中文字体使用系统 `C:\Windows\Fonts\simhei.ttf`（通过 `fyne.NewStaticResource` 注入主题），避免默认字体缺字；主题为暗色（背景 #0b1220、面板 #121e32、强调色 #38bdf8）。
- 所有远端调用都在后台 goroutine 中执行（`runAsync`），完成后经 `fyne.Do` 回到 UI 线程；连接失败/校验失败用对话框提示，未连接时点击导航会提示“尚未连接服务器”并回到连接页。
- 构建需要 CGO + gcc；`desktop_native.go`（`//go:build cgo`）负责注入窗口启动函数，`CGO_ENABLED=0` 构建时只有 Web 模式，`-desktop` 会提示改用 `-desktop=false`。窗口创建失败会记录错误并退出。

## 5. 测试与验证

### 5.1 自动化测试

```bash
go test ./...
```

- `internal/security`：端口/IP/CIDR/jail/参数校验、sshd 配置改写（含 Match 块保护、幂等）、fail2ban INI 合并与状态解析、IP 列表、端口提取、规则构造。
- `internal/sshconn`：配置归一化/校验/地址、缓存 key 不含明文密码、TOFU 首次拒绝并给出指纹、确认后写入 known_hosts 并执行命令、缓存复用、主机密钥变更拒绝、错误信息不含密码。
- `internal/filemgr`：路径校验、真实 SFTP 服务端（内存管道）上的上传/下载/重命名/在线保存/递归删除/根目录拒绝、二进制与大文件识别、覆盖上传保留权限（Windows 跳过权限断言）。
- `ui`：profiles 落盘/覆盖/删除、审计日志顺序与时间、模板函数（时间、端口、是/否/字节）、全部页面模板渲染、以及基于内置 SSH 服务器的端到端流程（首次连接指纹确认 → 连接成功 → 各功能页渲染 → 终端执行 → 审计记录，且不泄露密码）。
- 集成测试 `internal/sshconn/sshserver_test.go` 内置最小 SSH 服务器（ed25519 主机密钥、密码认证、exec），无需 Docker/真实服务器即可覆盖真实 goph 连接路径。
- `internal/nativeui`：连接配置存储（保存/覆盖/删除、Windows 跳过 0600 权限断言）、审计日志（倒序/条数/空指针安全）、`humanSize` 单位换算。

### 5.2 已执行的手工验证（Windows，回环）

- `GET /` 200、`/static/style.css|app.js` 200、未知路径 404、`/favicon.ico` 204。
- 无会话 POST 被 CSRF 拦截（303 + 提示，审计无记录）；带 token 的连接失败会展示错误并写入审计。
- 未连接访问 `/dashboard`、`/ssh`、`/fail2ban`、`/firewall`、`/terminal`、`/sftp` 均 303 回首页。
- 保存连接配置后首页正确回显；审计日志不包含密码明文。
- `go build ./...`、`go vet ./...`、`gofmt -l` 均通过。
- 桌面窗口（Fyne）：启动、中文显示、分组导航点击、未连接提示对话框、空表单校验、真实 SSH 的 TOFU 指纹确认对话框均已在窗口内手工验证。

### 5.3 未在此环境验证的部分

开发机为 Windows，主体测试通过内置 SSH 服务器完成；另在 WSL2（Ubuntu 24.04，systemd + OpenSSH 9.6 + fail2ban）中做了真实环境实测：

已实测通过：

- 真实 sshd 密码登录、TOFU 指纹确认、会话保持与总览信息；
- 终端真实命令（uid、架构）、SFTP 目录导航/`/etc/os-release` 文本预览/`/bin/ls` 二进制识别；
- SFTP 完整文件管理链路：新建目录 → 上传 → 列表回显 → 下载字节一致 → 在线保存 → 预览回显 → 重命名 → 删除文件 → 递归删除目录，磁盘侧逐项确认，审计记录完整；相对路径与非法路径被 400 拒绝；
- fail2ban 真实 jail 状态、UI 封禁 203.0.113.9（`fail2ban-client` 确认）与解封（列表恢复为空）；
- iptables 真实规则写入/移除、自锁保护（拒绝封禁 127.0.0.1）；
- 无密钥时拒绝关闭密码登录且远端 sshd 保持 `passwordauthentication yes`；
- `ssh.socket` 激活模式下 22 → 2222 → 22 端口切换，`ss` 显示监听变化且配置/覆盖文件正确回滚。

仍需在真实服务器复验：

- 非 root 且无 sudo、初始端口非 22、只允许密钥登录的生产环境；
- firewalld/ufw 的封禁与放行（本次仅验证 iptables）；
- Docker 容器内 iptables 由宿主机管理时的提示是否足够醒目；
- 多用户并发下配置备份与回滚的互斥（当前按单次操作隔离）。

## 6. 已知限制与后续工作

1. **桌面窗口为 Fyne 自绘**：需要 OpenGL 可用的桌面环境与 CGO/gcc 构建；无图形环境（服务器/精简系统）请用 `-desktop=false` 的 Web 模式。界面为代码绘制，未做高 DPI 逐档适配与屏幕阅读器支持。
2. **SFTP 无进度与断点续传**：上传/下载为整文件流式传输；上传上限 100 MiB、在线编辑上限 256 KiB、预览上限 64 KiB（超过 2 MiB 不读取）。未实现 chmod/chown、符号链接跟随、目录打包下载与传输进度条；大文件建议用独立 SFTP 客户端。
3. **终端为命令执行器**：不是完整 PTY 交互终端；适合执行单条诊断命令。
4. **fail2ban 白名单**目前按各 jail 汇总展示，写回时写入 `jail.local` 的 `[DEFAULT] ignoreip`；如需按 jail 独立维护可扩展。
5. **Windows 不支持 SSH 服务端**，因此“本机自测”场景需在 Linux 虚拟机或容器中进行。
6. 多用户/多会话并发操作同一台服务器时，配置备份与回滚按单次操作隔离，未做跨会话锁；生产使用建议同一时间只开一个面板会话。

## 7. 变更记录

- 2026-12-11：完成 README 全部功能（连接/TOFU、总览、SSH 安全、fail2ban、防火墙、终端、SFTP 只读、审计、连接配置），补单元与集成测试、构建脚本与文档。
- 2026-12-11：桌面化 UI 与文件管理增强（参考 GMSSH 交互形态）：左侧 Dock/窗口式布局/顶部时钟；SFTP 上传、下载、重命名、删除、新建目录、在线编辑（`internal/filemgr/ops.go`、`ui/handlers_sftp.go`），带大小限制、原子替换、路径穿越防护、CSRF 与审计；补单元测试并在 WSL 真实 SSH 环境走通全链路。
- 2026-12-11：WSL2 + Ubuntu 24.04 真实环境实测；补齐 SFTP 目录导航与预览；修复 `ssh.socket` 激活模式端口切换（socket 覆盖目录、停止服务后 `/run/sshd` 缺失导致 `sshd -t` 失败）与重启逻辑，22↔2222 往返验证通过。
- 2026-12-11：按需求改为桌面应用，左侧 Dock 按「主机 / SSH / 防火墙 / 文件」分组；先以 WebView2 实现，随后按要求改为 **Fyne 自绘界面**（`internal/nativeui`）：九个页面、暗色主题、中文字体、TOFU 指纹确认、统一对话框与异步加载，移除 WebView2 依赖；补 nativeui 单元测试并做窗口内交互验证。
