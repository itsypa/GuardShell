package ui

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
)

// DefaultConfigDir 返回 GuardShell 的本地配置目录。
func DefaultConfigDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("无法定位用户配置目录: %w", err)
	}
	dir := filepath.Join(base, "guardshell")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("创建配置目录失败: %w", err)
	}
	return dir, nil
}

// Profile 是保存的连接配置。出于安全考虑，不保存密码与私钥口令。
type Profile struct {
	Name    string `json:"name"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	KeyPath string `json:"keyPath,omitempty"`
}

type profileStore struct {
	path string
	mu   sync.Mutex
}

func newProfileStore(path string) (*profileStore, error) {
	if path == "" {
		dir, err := DefaultConfigDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(dir, "profiles.json")
	}
	return &profileStore{path: path}, nil
}

func (p *profileStore) load() []Profile {
	data, err := os.ReadFile(p.path)
	if err != nil {
		return nil
	}
	var list []Profile
	if err := json.Unmarshal(data, &list); err != nil {
		return nil
	}
	return list
}

func (p *profileStore) List() []Profile {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.load()
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list
}

func (p *profileStore) Save(prof Profile) error {
	prof.Name = strings.TrimSpace(prof.Name)
	if prof.Name == "" {
		return errors.New("配置名称不能为空")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.load()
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
	return p.write(list)
}

func (p *profileStore) Delete(name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.load()
	out := list[:0]
	for _, item := range list {
		if item.Name != name {
			out = append(out, item)
		}
	}
	return p.write(out)
}

func (p *profileStore) write(list []Profile) error {
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("写入连接配置失败: %w", err)
	}
	if err := os.Rename(tmp, p.path); err != nil {
		return fmt.Errorf("保存连接配置失败: %w", err)
	}
	return nil
}

// auditLog 是本地审计日志（JSON Lines），只记录操作行为，不记录密码。
type auditLog struct {
	path string
	mu   sync.Mutex
}

func newAuditLog(path string) (*auditLog, error) {
	if path == "" {
		dir, err := DefaultConfigDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(dir, "audit.log")
	}
	return &auditLog{path: path}, nil
}

func (a *auditLog) Add(entry auditEntry) {
	entry.Time = time.Now().Format(time.RFC3339)
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

func (a *auditLog) Recent(n int) []auditEntry {
	if n <= 0 {
		n = 100
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	data, err := os.ReadFile(a.path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	start := 0
	if len(lines) > n {
		start = len(lines) - n
	}
	entries := make([]auditEntry, 0, len(lines)-start)
	for _, line := range lines[start:] {
		var e auditEntry
		if err := json.Unmarshal([]byte(line), &e); err == nil {
			entries = append(entries, e)
		}
	}
	// 最新的在前。
	for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
		entries[i], entries[j] = entries[j], entries[i]
	}
	return entries
}
