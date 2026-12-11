package ui

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"ssh-security-panel/internal/sshconn"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/*
var staticFS embed.FS

// Options 配置 Web 服务。
type Options struct {
	Addr             string
	KnownHostsPath   string
	OperationTimeout time.Duration
	IdleTimeout      time.Duration
	AllowRemote      bool
	ProfilesPath     string
	AuditPath        string
	Version          string
}

// Server 是本地 Web 控制台。
type Server struct {
	opts     Options
	manager  *sshconn.Manager
	sessions *sessionStore
	profiles *profileStore
	audit    *auditLog
	logger   *slog.Logger

	tplMu sync.Mutex
	tpls  map[string]*template.Template
}

// New 创建服务器。
func New(opts Options, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	kh := opts.KnownHostsPath
	if kh == "" {
		kh = sshconn.DefaultKnownHostsPath()
	}
	opts.KnownHostsPath = kh
	if opts.OperationTimeout <= 0 {
		opts.OperationTimeout = 30 * time.Second
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 12 * time.Hour
	}
	if opts.Version == "" {
		opts.Version = "1.0.0"
	}

	manager := sshconn.NewManager(sshconn.ManagerOptions{
		KnownHostsPath:   kh,
		OperationTimeout: opts.OperationTimeout,
		IdleTimeout:      opts.IdleTimeout,
	})

	profiles, err := newProfileStore(opts.ProfilesPath)
	if err != nil {
		return nil, err
	}
	audit, err := newAuditLog(opts.AuditPath)
	if err != nil {
		return nil, err
	}

	return &Server{
		opts:     opts,
		manager:  manager,
		sessions: newSessionStore(opts.IdleTimeout),
		profiles: profiles,
		audit:    audit,
		logger:   logger,
		tpls:     map[string]*template.Template{},
	}, nil
}

// Handler 返回带中间件的 http.Handler。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /connect", s.handleConnect)
	mux.HandleFunc("POST /disconnect", s.handleDisconnect)
	mux.HandleFunc("POST /profiles/save", s.handleProfileSave)
	mux.HandleFunc("POST /profiles/delete", s.handleProfileDelete)

	mux.HandleFunc("GET /dashboard", s.handleDashboard)
	mux.HandleFunc("GET /ssh", s.handleSSHPage)
	mux.HandleFunc("POST /ssh/port", s.handleSSHPort)
	mux.HandleFunc("POST /ssh/auth", s.handleSSHAuth)
	mux.HandleFunc("POST /ssh/restart", s.handleSSHRestart)
	mux.HandleFunc("POST /ssh/restore", s.handleSSHRestore)

	mux.HandleFunc("GET /fail2ban", s.handleFail2banPage)
	mux.HandleFunc("POST /fail2ban/ban", s.handleFail2banBan)
	mux.HandleFunc("POST /fail2ban/unban", s.handleFail2banUnban)
	mux.HandleFunc("POST /fail2ban/unban-all", s.handleFail2banUnbanAll)
	mux.HandleFunc("POST /fail2ban/param", s.handleFail2banParam)
	mux.HandleFunc("POST /fail2ban/whitelist", s.handleFail2banWhitelist)

	mux.HandleFunc("GET /firewall", s.handleFirewallPage)
	mux.HandleFunc("POST /firewall/block", s.handleFirewallBlock)
	mux.HandleFunc("POST /firewall/unblock", s.handleFirewallUnblock)
	mux.HandleFunc("POST /firewall/allow", s.handleFirewallAllow)
	mux.HandleFunc("POST /firewall/disallow", s.handleFirewallDisallow)

	mux.HandleFunc("GET /terminal", s.handleTerminalPage)
	mux.HandleFunc("POST /terminal/run", s.handleTerminalRun)

	mux.HandleFunc("GET /sftp", s.handleSFTPPage)
	mux.HandleFunc("GET /sftp/view", s.handleSFTPView)
	mux.HandleFunc("GET /sftp/download", s.handleSFTPDownload)
	mux.HandleFunc("POST /sftp/test", s.handleSFTPTest)
	mux.HandleFunc("POST /sftp/upload", s.handleSFTPUpload)
	mux.HandleFunc("POST /sftp/rename", s.handleSFTPRename)
	mux.HandleFunc("POST /sftp/delete", s.handleSFTPDelete)
	mux.HandleFunc("POST /sftp/mkdir", s.handleSFTPMkdir)
	mux.HandleFunc("POST /sftp/save", s.handleSFTPSave)

	mux.HandleFunc("GET /audit", s.handleAuditPage)

	mux.Handle("GET /static/", http.FileServer(http.FS(staticFS)))

	return s.securityHeaders(s.hostCheck(mux))
}

// securityHeaders 加基础安全响应头，避免本地页面被注入或点击劫持。
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// hostCheck 防止 DNS 重绑定攻击：只接受回环 Host 头。
func (s *Server) hostCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHost(r.Host) {
			http.Error(w, "非法 Host 头", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// --- 会话 ---

type flash struct {
	Kind     string // success / error / warning
	Title    string
	Message  string
	Steps    []string
	Warnings []string
}

type session struct {
	id            string
	csrf          string
	connID        string
	created       time.Time
	lastSeen      time.Time
	flashes       []flash
	pendingConfig *sshconn.Config
	pendingFP     string
	pendingType   string
	mu            sync.Mutex
}

func newToken() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		panic("无法生成安全随机数: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

type sessionStore struct {
	mu  sync.Mutex
	m   map[string]*session
	ttl time.Duration
}

func newSessionStore(ttl time.Duration) *sessionStore {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &sessionStore{m: map[string]*session{}, ttl: ttl}
}

func (st *sessionStore) create() *session {
	now := time.Now()
	s := &session{id: newToken(), csrf: newToken(), created: now, lastSeen: now}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.m[s.id] = s
	// 顺带清理过期会话，避免无限增长。
	for id, old := range st.m {
		if now.Sub(old.lastSeen) > st.ttl {
			delete(st.m, id)
		}
	}
	return s
}

func (st *sessionStore) get(id string) (*session, bool) {
	if id == "" {
		return nil, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.m[id]
	if !ok {
		return nil, false
	}
	if time.Since(s.lastSeen) > st.ttl {
		delete(st.m, id)
		return nil, false
	}
	s.lastSeen = time.Now()
	return s, true
}

func (st *sessionStore) delete(id string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	delete(st.m, id)
}

// --- 会话辅助 ---

const cookieName = "guardshell_sid"

func (s *Server) currentSession(w http.ResponseWriter, r *http.Request) *session {
	if c, err := r.Cookie(cookieName); err == nil {
		if sess, ok := s.sessions.get(c.Value); ok {
			return sess
		}
	}
	sess := s.sessions.create()
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    sess.id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	return sess
}

func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) (*session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return nil, false
	}
	sess, ok := s.sessions.get(c.Value)
	if !ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return nil, false
	}
	return sess, true
}

func (s *Server) checkCSRF(r *http.Request, sess *session) error {
	token := r.FormValue("csrf")
	if subtle.ConstantTimeCompare([]byte(token), []byte(sess.csrf)) != 1 {
		return errors.New("CSRF 校验失败，请刷新页面后重试")
	}
	return nil
}

// conn 返回当前会话绑定的连接。
func (s *Server) conn(sess *session) (*sshconn.Connection, error) {
	if sess.connID == "" {
		return nil, errors.New("尚未连接服务器")
	}
	c, ok := s.manager.Get(sess.connID)
	if !ok {
		sess.connID = ""
		return nil, errors.New("SSH 连接已断开，请重新连接")
	}
	return c, nil
}

func (s *Server) addFlash(sess *session, f flash) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.flashes = append(sess.flashes, f)
	// 只保留最近 8 条，避免堆积。
	if len(sess.flashes) > 8 {
		sess.flashes = sess.flashes[len(sess.flashes)-8:]
	}
}

func (s *Server) takeFlashes(sess *session) []flash {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	out := sess.flashes
	sess.flashes = nil
	return out
}

// --- 审计 ---

type auditEntry struct {
	Time    string `json:"time"`
	Action  string `json:"action"`
	Target  string `json:"target"`
	User    string `json:"user"`
	Outcome string `json:"outcome"`
}

// --- 日志辅助 ---

func (s *Server) logError(msg string, err error) {
	if err == nil {
		return
	}
	s.logger.Error(msg, "err", err)
}

// Render 渲染页面。
func (s *Server) render(w http.ResponseWriter, page string, data any) {
	tpl, err := s.templateFor(page)
	if err != nil {
		s.logger.Error("加载模板失败", "page", page, "err", err)
		http.Error(w, "模板加载失败", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tpl.ExecuteTemplate(w, "base", data); err != nil {
		s.logger.Error("渲染模板失败", "page", page, "err", err)
	}
}

func (s *Server) templateFor(page string) (*template.Template, error) {
	s.tplMu.Lock()
	defer s.tplMu.Unlock()
	if t, ok := s.tpls[page]; ok {
		return t, nil
	}
	files := []string{"templates/base.html", "templates/" + page + ".html"}
	t, err := template.New("base").Funcs(templateFuncs()).ParseFS(templateFS, files...)
	if err != nil {
		return nil, fmt.Errorf("解析模板 %s: %w", page, err)
	}
	s.tpls[page] = t
	return t, nil
}

// Close 释放连接资源。
func (s *Server) Close() {
	s.manager.CloseAll()
}

// ReapIdle 回收空闲超时的缓存连接，返回回收数量。
func (s *Server) ReapIdle() int {
	return s.manager.ReapIdle()
}
