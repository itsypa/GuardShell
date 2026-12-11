// Package sshconn 负责与目标服务器建立、复用和关闭 SSH 连接。
//
// 设计要点：
//   - 只使用一层的 *goph.Client；不依赖远端 Agent，也不额外开放端口。
//   - 主机密钥采用 TOFU（首次信任）策略，指纹写入本地 known_hosts 文件。
//   - 连接按配置缓存复用，避免每次操作重新握手（见 manager.go）。
package sshconn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/melbahja/goph/v2"
)

// DefaultPort 是 SSH 的默认端口。
const DefaultPort = 22

// DefaultTimeout 是建立 TCP/SSH 握手的默认超时时间。
const DefaultTimeout = 15 * time.Second

// Config 描述一个 SSH 连接目标。密码与私钥口令只保存在内存中，绝不落盘。
type Config struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	KeyPath string `json:"key_path"`

	// Password 与 Passphrase 属于敏感信息，不参与序列化，也不写入日志。
	Password   string `json:"-"`
	Passphrase string `json:"-"`

	// TrustNewHostKey 为 true 时，首次连接会把服务器主机密钥指纹写入 known_hosts。
	// UI 会先展示指纹，经用户确认后才置为 true 再重试。
	TrustNewHostKey bool `json:"-"`

	// KnownHostsPath 为空时使用 DefaultKnownHostsPath()。
	KnownHostsPath string        `json:"-"`
	Timeout        time.Duration `json:"-"`
}

var (
	hostPattern = regexp.MustCompile(`^[A-Za-z0-9._:%\-\[\]]+$`)
	userPattern = regexp.MustCompile(`^[A-Za-z0-9._@\\\-]{1,64}$`)
)

// Normalized 返回补齐默认值、展开 ~ 后的副本。
func (c Config) Normalized() Config {
	c.Host = strings.TrimSpace(c.Host)
	// 允许用户输入 [::1] 形式的 IPv6 字面量。
	if strings.HasPrefix(c.Host, "[") && strings.HasSuffix(c.Host, "]") {
		c.Host = strings.TrimSuffix(strings.TrimPrefix(c.Host, "["), "]")
	}
	c.User = strings.TrimSpace(c.User)
	c.KeyPath = ExpandHome(strings.TrimSpace(c.KeyPath))
	if c.Port == 0 {
		c.Port = DefaultPort
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.KnownHostsPath == "" {
		c.KnownHostsPath = DefaultKnownHostsPath()
	}
	c.KnownHostsPath = ExpandHome(c.KnownHostsPath)
	return c
}

// Validate 校验连接参数，并确认私钥文件可用。
func (c Config) Validate() error {
	if c.Host == "" {
		return errors.New("服务器地址不能为空")
	}
	if len(c.Host) > 253 {
		return errors.New("服务器地址过长")
	}
	if !hostPattern.MatchString(c.Host) {
		return fmt.Errorf("服务器地址包含非法字符: %q", c.Host)
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("端口必须在 1-65535 之间，当前为 %d", c.Port)
	}
	if c.User == "" {
		return errors.New("登录用户名不能为空")
	}
	if !userPattern.MatchString(c.User) {
		return fmt.Errorf("登录用户名包含非法字符: %q", c.User)
	}
	if c.Password == "" && c.KeyPath == "" {
		return errors.New("请至少提供密码或私钥文件")
	}
	if c.KeyPath != "" {
		info, err := os.Stat(c.KeyPath)
		if err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("私钥文件不存在: %s", c.KeyPath)
			}
			return fmt.Errorf("无法读取私钥文件 %s: %w", c.KeyPath, err)
		}
		if info.IsDir() {
			return fmt.Errorf("私钥路径是目录而不是文件: %s", c.KeyPath)
		}
		if info.Size() > 1<<20 {
			return errors.New("私钥文件过大（超过 1 MiB），已拒绝读取")
		}
	}
	return nil
}

// Address 返回 host:port 形式的目标地址。
func (c Config) Address() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

// Label 返回用于界面展示的连接标识（不含任何凭据）。
func (c Config) Label() string {
	return fmt.Sprintf("%s@%s:%d", c.User, c.Host, c.Port)
}

// NewClient 依据配置建立一个 goph 客户端。
func NewClient(cfg Config) (*goph.Client, error) {
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	opts := []goph.Option{
		goph.WithPort(uint(cfg.Port)),
		goph.WithTimeout(cfg.Timeout),
	}
	if cfg.Password != "" {
		opts = append(opts, goph.WithPassword(cfg.Password))
	}
	if cfg.KeyPath != "" {
		opts = append(opts, goph.WithKeyFile(cfg.KeyPath, cfg.Passphrase))
	}

	cb, err := newHostKeyCallback(cfg)
	if err != nil {
		return nil, err
	}
	opts = append(opts, goph.WithHostKeyCallback(cb))

	client, err := goph.New(cfg.User, cfg.Host, opts...)
	if err != nil {
		return nil, err
	}
	return client, nil
}

// ExpandHome 将开头的 ~ 展开为当前用户主目录。
func ExpandHome(p string) string {
	if p == "" {
		return ""
	}
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
