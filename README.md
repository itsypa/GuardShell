Go SSH 安全管理面板 · 开发文档
目标：从零实现一个本地运行的 Go 应用，通过 SSH 远程管理服务器安全配置。
功能范围：基础 SSH 连接、SSH 端口修改、密码/密钥登录管理、Fail2ban 自动拉黑、IP 黑白名单，并为后期文件管理预留 SFTP 接口。
技术栈：Go 1.21+、github.com/melbahja/goph/v2、github.com/pkg/sftp
核心原则：所有操作通过 SSH 远程执行命令完成，不在目标服务器安装 Agent，不新增监听端口。客户端运行在本地。

更新记录
初版：覆盖 SSH 连接、端口修改、认证方式管理、Fail2ban、IP 黑白名单、SFTP 预留

1. 项目初始化
bash
mkdir ssh-security-panel && cd ssh-security-panel
go mod init ssh-security-panel
go get github.com/melbahja/goph/v2
go get github.com/pkg/sftp
目录结构：

text
ssh-security-panel/
├── main.go
├── go.mod
├── DEV_DOC.md
├── internal/
│   ├── sshconn/          # SSH 连接管理
│   ├── security/         # 安全策略管理
│   │   ├── sshd.go       # 端口/认证方式
│   │   ├── fail2ban.go   # Fail2ban 管理
│   │   └── firewall.go   # IP 黑白名单
│   └── filemgr/          # 后期文件管理（预留）
└── ui/                   # 图形界面（Web 或桌面壳）
2. SSH 连接层（基础连接功能）
使用 goph/v2 建立连接，支持密码、密钥、带 passphrase 的密钥三种认证方式。连接对象应缓存复用，避免每次操作重新握手。

internal/sshconn/client.go

go
package sshconn

import (
    "time"
    "github.com/melbahja/goph/v2"
)

type Config struct {
    Host       string
    Port       int        // 默认 22
    User       string
    Password   string
    KeyPath    string
    Passphrase string
}

func NewClient(cfg Config) (*goph.Client, error) {
    port := cfg.Port
    if port == 0 {
        port = 22
    }

    opts := []goph.Option{
        goph.WithPort(uint(port)),
        goph.WithTimeout(10 * time.Second),
    }

    if cfg.Password != "" {
        opts = append(opts, goph.WithPassword(cfg.Password))
    }
    if cfg.KeyPath != "" {
        opts = append(opts, goph.WithKeyFile(cfg.KeyPath, cfg.Passphrase))
    }

    return goph.New(cfg.User, cfg.Host, opts...)
}
关键说明：goph.New 返回的 client 可直接用于 client.Run("command") 执行远程命令，输出为 []byte。

3. SSH 端口修改
本质是远程修改 /etc/ssh/sshd_config 并重启 sshd。必须做好回滚机制，防止把自己锁在外面。

internal/security/sshd.go

go
package security

import (
    "fmt"
    "github.com/melbahja/goph/v2"
)

// ChangeSSHPort 修改 SSH 端口
func ChangeSSHPort(client *goph.Client, newPort int) error {
    // 1. 备份原配置
    _, err := client.Run("sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak")
    if err != nil {
        return fmt.Errorf("备份配置失败: %w", err)
    }

    // 2. 使用 sed 替换或追加 Port 行
    cmd := fmt.Sprintf(
        `sudo sed -i 's/^#*Port .*/Port %d/' /etc/ssh/sshd_config && `+
            `grep -q '^Port ' /etc/ssh/sshd_config || echo 'Port %d' | sudo tee -a /etc/ssh/sshd_config`,
        newPort, newPort,
    )
    _, err = client.Run(cmd)
    if err != nil {
        return fmt.Errorf("修改端口配置失败: %w", err)
    }

    // 3. 验证配置语法
    out, err := client.Run("sudo sshd -t")
    if err != nil {
        client.Run("sudo cp /etc/ssh/sshd_config.bak /etc/ssh/sshd_config")
        return fmt.Errorf("配置语法错误，已回滚: %s", string(out))
    }

    // 4. 重启 sshd
    _, err = client.Run("sudo systemctl restart sshd || sudo systemctl restart ssh")
    if err != nil {
        client.Run("sudo cp /etc/ssh/sshd_config.bak /etc/ssh/sshd_config")
        client.Run("sudo systemctl restart sshd || sudo systemctl restart ssh")
        return fmt.Errorf("重启 sshd 失败，已回滚: %w", err)
    }

    return nil
}

// SetPasswordAuth 开启/关闭密码登录
func SetPasswordAuth(client *goph.Client, enable bool) error {
    val := "no"
    if enable {
        val = "yes"
    }
    cmd := fmt.Sprintf(
        `sudo sed -i 's/^#*PasswordAuthentication .*/PasswordAuthentication %s/' /etc/ssh/sshd_config`,
        val,
    )
    if _, err := client.Run(cmd); err != nil {
        return err
    }
    _, err := client.Run("sudo systemctl restart sshd || sudo systemctl restart ssh")
    return err
}

// SetPubkeyAuth 开启/关闭密钥登录
func SetPubkeyAuth(client *goph.Client, enable bool) error {
    val := "no"
    if enable {
        val = "yes"
    }
    cmd := fmt.Sprintf(
        `sudo sed -i 's/^#*PubkeyAuthentication .*/PubkeyAuthentication %s/' /etc/ssh/sshd_config`,
        val,
    )
    if _, err := client.Run(cmd); err != nil {
        return err
    }
    _, err := client.Run("sudo systemctl restart sshd || sudo systemctl restart ssh")
    return err
}
关键说明：Port 指令在 sshd 中是累加的（多行 Port 会监听多个端口），但多数发行版只保留一行，sed 替换比追加更安全。修改后必须用 sshd -t 验证语法。

4. Fail2ban 管理（自动拉黑）
Fail2ban 本身运行在服务器上，应用通过 SSH 执行 fail2ban-client 命令来管理它，不要求在服务器安装额外软件。

internal/security/fail2ban.go

go
package security

import (
    "fmt"
    "strings"
    "github.com/melbahja/goph/v2"
)

// GetJailStatus 获取指定 jail 的状态
func GetJailStatus(client *goph.Client, jail string) (string, error) {
    out, err := client.Run(fmt.Sprintf("sudo fail2ban-client status %s", jail))
    if err != nil {
        return "", fmt.Errorf("获取 fail2ban 状态失败: %w", err)
    }
    return string(out), nil
}

// BanIP 手动封禁 IP
func BanIP(client *goph.Client, jail, ip string) error {
    if !isValidIP(ip) {
        return fmt.Errorf("无效的 IP 地址: %s", ip)
    }
    _, err := client.Run(fmt.Sprintf("sudo fail2ban-client set %s banip %s", jail, ip))
    return err
}

// UnbanIP 解封 IP
func UnbanIP(client *goph.Client, jail, ip string) error {
    if !isValidIP(ip) {
        return fmt.Errorf("无效的 IP 地址: %s", ip)
    }
    _, err := client.Run(fmt.Sprintf("sudo fail2ban-client set %s unbanip %s", jail, ip))
    return err
}

// SetFail2banParam 修改 jail 参数（maxretry / bantime / findtime）
func SetFail2banParam(client *goph.Client, jail, param, value string) error {
    allowed := map[string]bool{"maxretry": true, "bantime": true, "findtime": true}
    if !allowed[param] {
        return fmt.Errorf("不支持的参数: %s", param)
    }
    cmd := fmt.Sprintf(
        `echo -e "[%s]\n%s = %s" | sudo tee -a /etc/fail2ban/jail.local && sudo fail2ban-client reload`,
        jail, param, value,
    )
    _, err := client.Run(cmd)
    return err
}

func isValidIP(ip string) bool {
    return strings.Count(ip, ".") == 3 || strings.Contains(ip, ":")
}
安全注意：所有传入 shell 命令的 IP 和参数必须经过校验或白名单过滤，防止命令注入。生产环境建议用 net.ParseIP / net.ParseCIDR 做严格校验。

5. IP 黑白名单（防火墙管理）
通过 SSH 执行 iptables / firewall-cmd 命令，需先检测服务器使用的防火墙类型。

internal/security/firewall.go

go
package security

import (
    "fmt"
    "strings"
    "github.com/melbahja/goph/v2"
)

// DetectFirewall 检测防火墙类型
func DetectFirewall(client *goph.Client) (string, error) {
    out, _ := client.Run("command -v firewall-cmd >/dev/null 2>&1 && echo firewalld || echo iptables")
    result := strings.TrimSpace(string(out))
    if result == "firewalld" {
        status, _ := client.Run("systemctl is-active firewalld")
        if strings.TrimSpace(string(status)) == "active" {
            return "firewalld", nil
        }
    }
    return "iptables", nil
}

// BlockIP 封禁 IP（加入黑名单）
func BlockIP(client *goph.Client, ip string) error {
    fw, _ := DetectFirewall(client)
    if fw == "firewalld" {
        rule := fmt.Sprintf(`rule family="ipv4" source address="%s" drop`, ip)
        _, err := client.Run(fmt.Sprintf(`sudo firewall-cmd --add-rich-rule='%s' --permanent && sudo firewall-cmd --reload`, rule))
        return err
    }
    _, err := client.Run(fmt.Sprintf("sudo iptables -A INPUT -s %s -j DROP", ip))
    if err != nil {
        return err
    }
    client.Run("sudo netfilter-persistent save 2>/dev/null || sudo iptables-save | sudo tee /etc/iptables/rules.v4 2>/dev/null")
    return nil
}

// UnblockIP 解封 IP
func UnblockIP(client *goph.Client, ip string) error {
    fw, _ := DetectFirewall(client)
    if fw == "firewalld" {
        rule := fmt.Sprintf(`rule family="ipv4" source address="%s" drop`, ip)
        _, err := client.Run(fmt.Sprintf(`sudo firewall-cmd --remove-rich-rule='%s' --permanent && sudo firewall-cmd --reload`, rule))
        return err
    }
    _, err := client.Run(fmt.Sprintf("sudo iptables -D INPUT -s %s -j DROP", ip))
    if err != nil {
        return err
    }
    client.Run("sudo netfilter-persistent save 2>/dev/null || sudo iptables-save | sudo tee /etc/iptables/rules.v4 2>/dev/null")
    return nil
}

// ListBlockedIPs 列出已封禁 IP（iptables 场景）
func ListBlockedIPs(client *goph.Client) (string, error) {
    fw, _ := DetectFirewall(client)
    if fw == "firewalld" {
        out, err := client.Run("sudo firewall-cmd --list-rich-rules | grep 'drop'")
        return string(out), err
    }
    out, err := client.Run("sudo iptables -L INPUT -n --line-numbers | grep DROP")
    return string(out), err
}
关键说明：iptables 规则默认重启后丢失，必须持久化。firewalld 的 rich rule 用 --permanent + --reload 保证重启生效。

6. 文件管理（后期扩展，SFTP 预留）
现在不需要实现完整文件管理，但连接层要预留 SFTP 接口。goph.Client 提供了 NewSftp() 方法直接返回 *sftp.Client，后期复用同一个 SSH 连接即可，不需要额外认证或端口。

internal/sshconn/sftp.go

go
package sshconn

import (
    "github.com/melbahja/goph/v2"
    "github.com/pkg/sftp"
)

// NewSFTPClient 从已有 SSH 连接创建 SFTP 客户端
func NewSFTPClient(sshClient *goph.Client) (*sftp.Client, error) {
    return sshClient.NewSftp()
}
7. 图形界面层（最小可行方案）
方案 A：本地 Web UI（最快出原型）

后端：Go 的 net/http + html/template 或 gin

终端：xterm.js（前端）+ WebSocket 转发到 Go 的 SSH 会话

表单页面：连接管理、端口修改、Fail2ban 规则、IP 黑名单增删

方案 B：桌面应用（体验更好）

wails（Go + 前端）或 tauri（Rust 壳 + Go sidecar）

UI 完全本地渲染，不暴露任何 Web 端口

建议：先用方案 A 快速验证功能链路，稳定后再考虑用 wails 套壳做成桌面应用。

8. 开发顺序与验证清单
阶段	任务	验证方式
1	SSH 连接层	能连上服务器并执行 ls /tmp
2	IP 黑名单（iptables）	封禁一个测试 IP，确认规则生效且可解封
3	SSH 端口修改	在测试机上改端口，用新端口重连成功
4	密码/密钥登录开关	关闭密码登录后确认密钥可连、密码不可连
5	Fail2ban 管理	查看 status、手动 ban/unban 一个 IP
6	UI 集成	上述功能在界面上可操作
7	SFTP 预留接口	确认 NewSFTPClient 返回可用实例
9. 关键风险与规避
风险 1：修改 SSH 端口/认证方式导致失联
规避：每次修改前备份 sshd_config，修改后先 sshd -t 验证，重启失败自动回滚。测试时保留一个已连接的 SSH 会话不关闭，新开窗口验证。

风险 2：iptables 规则重启丢失
规避：封禁操作后自动执行持久化（netfilter-persistent save 或写 rules.v4）。如果服务器不支持持久化，在 UI 上提示用户。

风险 3：命令注入
规避：所有 IP、端口、参数值在拼接到 shell 命令前必须校验。IP 用 net.ParseIP，端口用整数范围检查，Fail2ban 参数名用白名单。

风险 4：sudo 权限
规避：应用需要以有 sudo 权限的用户连接。如果使用普通用户，需在服务器配置 NOPASSWD 的 sudo 规则（仅限 sshd、fail2ban-client、iptables/firewall-cmd 相关命令）。这是用户侧的前置条件，在文档和 UI 中明确说明。