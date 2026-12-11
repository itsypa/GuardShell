package sshconn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// knownHostsMu 串行化 known_hosts 的追加写，避免并发连接交错写入。
var knownHostsMu sync.Mutex

// DefaultKnownHostsPath 返回 GuardShell 自己的 known_hosts 路径。
// 使用独立文件而不是 ~/.ssh/known_hosts，避免与系统 ssh 客户端互相影响。
func DefaultKnownHostsPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = "."
	}
	return filepath.Join(dir, "guardshell", "known_hosts")
}

// UnknownHostKeyError 表示该主机尚未被信任。UI 会展示指纹并要求用户确认。
type UnknownHostKeyError struct {
	Host        string
	Fingerprint string
	KeyType     string
}

func (e *UnknownHostKeyError) Error() string {
	return fmt.Sprintf("主机 %s 的主机密钥未知（%s %s），需要确认指纹后才能连接", e.Host, e.KeyType, e.Fingerprint)
}

// HostKeyMismatchError 表示远端主机密钥与已保存的不一致，可能是中间人攻击。
type HostKeyMismatchError struct {
	Host        string
	Fingerprint string
	Known       []string
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("主机 %s 的主机密钥已变更（当前 %s，已保存 %s）。这可能是中间人攻击，已拒绝连接",
		e.Host, e.Fingerprint, strings.Join(e.Known, ", "))
}

// newHostKeyCallback 构造 TOFU 主机密钥校验回调。
func newHostKeyCallback(cfg Config) (ssh.HostKeyCallback, error) {
	path := cfg.KnownHostsPath
	if path == "" {
		path = DefaultKnownHostsPath()
	}
	if err := ensureKnownHostsFile(path); err != nil {
		return nil, fmt.Errorf("初始化 known_hosts 失败: %w", err)
	}
	callback, err := knownhosts.New(path)
	if err != nil {
		return nil, fmt.Errorf("加载 known_hosts (%s) 失败: %w", path, err)
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := callback(hostname, remote, key)
		if err == nil {
			return nil
		}

		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) {
			if len(keyErr.Want) > 0 {
				known := make([]string, 0, len(keyErr.Want))
				for _, want := range keyErr.Want {
					known = append(known, ssh.FingerprintSHA256(want.Key))
				}
				return &HostKeyMismatchError{
					Host:        hostname,
					Fingerprint: ssh.FingerprintSHA256(key),
					Known:       known,
				}
			}
			if !cfg.TrustNewHostKey {
				return &UnknownHostKeyError{
					Host:        hostname,
					Fingerprint: ssh.FingerprintSHA256(key),
					KeyType:     key.Type(),
				}
			}
			if err := appendKnownHost(path, hostname, key); err != nil {
				return fmt.Errorf("写入 known_hosts 失败: %w", err)
			}
			return nil
		}
		return err
	}, nil
}

func ensureKnownHostsFile(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

func appendKnownHost(path, hostname string, key ssh.PublicKey) error {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	if err := ensureKnownHostsFile(path); err != nil {
		return err
	}
	line := knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key) + "\n"
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.WriteString(line); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return nil
}

// KnownHostEntry 是 known_hosts 中一条可读记录，用于 UI 展示。
type KnownHostEntry struct {
	Line        int
	Hosts       string
	Fingerprint string
	KeyType     string
	Raw         string
}

// ListKnownHosts 读取 known_hosts 文件并返回可解析的主机记录。
// 无法解析的行（例如 @cert-authority）会被跳过。
func ListKnownHosts(path string) ([]KnownHostEntry, error) {
	if path == "" {
		path = DefaultKnownHostsPath()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var entries []KnownHostEntry
	for i, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "@") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}
		key, comment := knownhostsParseKey(fields[1], fields[2])
		if key == nil {
			continue
		}
		entries = append(entries, KnownHostEntry{
			Line:        i + 1,
			Hosts:       fields[0],
			Fingerprint: ssh.FingerprintSHA256(key),
			KeyType:     key.Type(),
			Raw:         trimmed,
		})
		_ = comment
	}
	return entries, nil
}

func knownhostsParseKey(keyType, b64 string) (ssh.PublicKey, string) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyType + " " + b64))
	if err != nil {
		return nil, ""
	}
	return key, ""
}

// ForgetKnownHost 删除 known_hosts 中匹配 host 的记录（host 可带端口）。
// 返回删除的行数。仅用于用户明确要求重置某个主机指纹的场景。
func ForgetKnownHost(path, host string) (int, error) {
	if path == "" {
		path = DefaultKnownHostsPath()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	normalized := knownhosts.Normalize(host)
	lines := strings.Split(string(data), "\n")
	out := make([]string, 0, len(lines))
	removed := 0
	for _, line := range lines {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 1 && !strings.HasPrefix(fields[0], "#") && !strings.HasPrefix(fields[0], "@") {
			match := false
			for _, h := range strings.Split(fields[0], ",") {
				if h == normalized || h == host {
					match = true
					break
				}
			}
			if match {
				removed++
				continue
			}
		}
		out = append(out, line)
	}
	if removed == 0 {
		return 0, nil
	}
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	tmp := fmt.Sprintf("%s.tmp-%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, []byte(strings.Join(out, "\n")), 0o600); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return removed, nil
}
