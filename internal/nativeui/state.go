// Package nativeui 用 Fyne 自绘界面实现 GuardShell 桌面端。
// 所有控件均由 Fyne 在 canvas 上绘制，不依赖 WebView/浏览器。
package nativeui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"ssh-security-panel/internal/sshconn"
	"ssh-security-panel/ui"
)

// Options 是桌面端启动所需的路径与超时配置。
type Options struct {
	KnownHostsPath string
	ProfilesPath   string
	AuditPath      string
	Timeout        time.Duration
	IdleTimeout    time.Duration
	Version        string
}

// auditEntry 与 Web 面板审计格式保持一致，便于共用 audit.log。
type auditEntry struct {
	Time    string `json:"time"`
	Action  string `json:"action"`
	Target  string `json:"target"`
	User    string `json:"user"`
	Outcome string `json:"outcome"`
}

type auditLog struct {
	mu   sync.Mutex
	path string
}

func (a *auditLog) Add(action, target, user, outcome string) {
	if a == nil || a.path == "" {
		return
	}
	entry := auditEntry{
		Time:    time.Now().Format(time.RFC3339),
		Action:  action,
		Target:  target,
		User:    user,
		Outcome: outcome,
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

// Recent 返回最近 n 条审计记录（新的在前）。
func (a *auditLog) Recent(n int) []auditEntry {
	if a == nil || a.path == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	data, err := os.ReadFile(a.path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	out := make([]auditEntry, 0, n)
	for i := len(lines) - 1; i >= 0 && len(out) < n; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var e auditEntry
		if json.Unmarshal([]byte(line), &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

type profileStore struct {
	mu   sync.Mutex
	path string
}

func newProfileStore(path string) (*profileStore, error) {
	if path == "" {
		dir, err := ui.DefaultConfigDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(dir, "profiles.json")
	}
	return &profileStore{path: path}, nil
}

func (p *profileStore) List() []ui.Profile {
	p.mu.Lock()
	defer p.mu.Unlock()
	data, err := os.ReadFile(p.path)
	if err != nil {
		return nil
	}
	var list []ui.Profile
	if json.Unmarshal(data, &list) != nil {
		return nil
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list
}

func (p *profileStore) Save(prof ui.Profile) error {
	prof.Name = strings.TrimSpace(prof.Name)
	if prof.Name == "" {
		return errors.New("配置名称不能为空")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.loadLocked()
	replaced := false
	for i := range list {
		if list[i].Name == prof.Name {
			list[i] = prof
			replaced = true
		}
	}
	if !replaced {
		list = append(list, prof)
	}
	return p.writeLocked(list)
}

func (p *profileStore) Delete(name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.loadLocked()
	out := list[:0]
	for _, item := range list {
		if item.Name != name {
			out = append(out, item)
		}
	}
	return p.writeLocked(out)
}

func (p *profileStore) loadLocked() []ui.Profile {
	data, err := os.ReadFile(p.path)
	if err != nil {
		return nil
	}
	var list []ui.Profile
	if json.Unmarshal(data, &list) != nil {
		return nil
	}
	return list
}

func (p *profileStore) writeLocked(list []ui.Profile) error {
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("写入连接配置失败: %w", err)
	}
	return os.Rename(tmp, p.path)
}

// newManager 构建连接管理器。
func newManager(opts Options) *sshconn.Manager {
	return sshconn.NewManager(sshconn.ManagerOptions{
		KnownHostsPath:   opts.KnownHostsPath,
		OperationTimeout: opts.Timeout,
		IdleTimeout:      opts.IdleTimeout,
	})
}
