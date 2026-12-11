package sshconn

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/melbahja/goph/v2"
)

// ManagerOptions 控制连接缓存的全局行为。
type ManagerOptions struct {
	// KnownHostsPath 为全局 known_hosts 路径；单个 Config 中的值优先。
	KnownHostsPath string
	// OperationTimeout 是单条远端命令的默认超时时间。
	OperationTimeout time.Duration
	// IdleTimeout 是缓存连接的空闲回收时间，<=0 表示不回收。
	IdleTimeout time.Duration
}

// Connection 是一条已建立的 SSH 连接及其执行器。
type Connection struct {
	ID        string
	Client    *goph.Client
	Executor  Executor
	Config    Config
	CreatedAt time.Time

	mu       sync.Mutex
	lastUsed time.Time
}

// Touch 刷新最近使用时间。
func (c *Connection) Touch() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.lastUsed = time.Now()
	c.mu.Unlock()
}

// LastUsed 返回最近一次使用时间。
func (c *Connection) LastUsed() time.Time {
	if c == nil {
		return time.Time{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastUsed
}

// Close 关闭底层 TCP/SSH 连接。
func (c *Connection) Close() error {
	if c == nil || c.Client == nil {
		return nil
	}
	return c.Client.Close()
}

// Target 返回 user@host:port，用于日志与界面展示。
func (c *Connection) Target() string {
	if c == nil {
		return ""
	}
	return c.Config.Label()
}

// Manager 缓存并复用 SSH 连接。
type Manager struct {
	mu    sync.Mutex
	conns map[string]*Connection
	opts  ManagerOptions
}

// NewManager 创建连接管理器。
func NewManager(opts ManagerOptions) *Manager {
	if opts.OperationTimeout <= 0 {
		opts.OperationTimeout = 90 * time.Second
	}
	if opts.KnownHostsPath == "" {
		opts.KnownHostsPath = DefaultKnownHostsPath()
	}
	return &Manager{conns: make(map[string]*Connection), opts: opts}
}

// Connect 建立（或复用）连接。相同目标 + 相同凭据会命中缓存。
func (m *Manager) Connect(cfg Config) (*Connection, error) {
	// 先套用管理器默认的 known_hosts，再做归一化，
	// 否则 Normalized 会先把空值填成全局默认，导致 ManagerOptions 失效。
	if cfg.KnownHostsPath == "" {
		cfg.KnownHostsPath = m.opts.KnownHostsPath
	}
	cfg = cfg.Normalized()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	cacheKey := configKey(cfg)

	m.mu.Lock()
	if existing, ok := m.conns[cacheKey]; ok {
		if existing.Client != nil {
			existing.Touch()
			m.mu.Unlock()
			return existing, nil
		}
		delete(m.conns, cacheKey)
	}
	m.mu.Unlock()

	client, err := NewClient(cfg)
	if err != nil {
		return nil, err
	}

	conn := &Connection{
		ID:        newID(),
		Client:    client,
		Executor:  Executor{Client: client, Timeout: m.opts.OperationTimeout},
		Config:    cfg,
		CreatedAt: time.Now(),
		lastUsed:  time.Now(),
	}

	m.mu.Lock()
	m.conns[cacheKey] = conn
	m.mu.Unlock()

	return conn, nil
}

// Get 按连接 ID 查找。
func (m *Manager) Get(id string) (*Connection, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.conns {
		if c.ID == id {
			return c, true
		}
	}
	return nil, false
}

// Close 关闭并移除指定 ID 的连接。
func (m *Manager) Close(id string) error {
	m.mu.Lock()
	var found *Connection
	for key, c := range m.conns {
		if c.ID == id {
			found = c
			delete(m.conns, key)
			break
		}
	}
	m.mu.Unlock()
	if found == nil {
		return errors.New("连接不存在或已关闭")
	}
	return found.Close()
}

// CloseAll 关闭所有缓存连接。
func (m *Manager) CloseAll() error {
	m.mu.Lock()
	conns := make([]*Connection, 0, len(m.conns))
	for key, c := range m.conns {
		conns = append(conns, c)
		delete(m.conns, key)
	}
	m.mu.Unlock()

	var errs []string
	for _, c := range conns {
		if err := c.Close(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("关闭连接时出现错误: %s", strings.Join(errs, "; "))
	}
	return nil
}

// ReapIdle 关闭空闲超时的连接，返回关闭数量。
func (m *Manager) ReapIdle() int {
	if m.opts.IdleTimeout <= 0 {
		return 0
	}
	cutoff := time.Now().Add(-m.opts.IdleTimeout)

	m.mu.Lock()
	var stale []*Connection
	for key, c := range m.conns {
		if c.LastUsed().Before(cutoff) {
			stale = append(stale, c)
			delete(m.conns, key)
		}
	}
	m.mu.Unlock()

	for _, c := range stale {
		_ = c.Close()
	}
	return len(stale)
}

// Count 返回缓存中的连接数量。
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.conns)
}

func configKey(cfg Config) string {
	h := sha256.New()
	// 使用 \\x00 分隔，避免不同字段拼接产生歧义。
	parts := []string{
		cfg.Host,
		fmt.Sprint(cfg.Port),
		cfg.User,
		cfg.KeyPath,
		hashSecret(cfg.Password),
		hashSecret(cfg.Passphrase),
		cfg.KnownHostsPath,
	}
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func hashSecret(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func newID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
