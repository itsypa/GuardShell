package ui

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// startFakeSSHForUI 启动一个最小 SSH 服务器：密码固定为 secret，任何 exec 返回 fake-ok。
// 它让 UI 集成测试可以走真实的 goph 连接路径，而无需真实的 Linux 服务器。
func startFakeSSHForUI(t *testing.T) (host string, port int) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "secret" {
				return nil, nil
			}
			return nil, fmt.Errorf("密码错误")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					_ = conn.Close()
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "session only")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range chReqs {
							switch req.Type {
							case "exec":
								_ = req.Reply(true, nil)
								_, _ = ch.Write([]byte("fake-ok"))
								// 留出时间让客户端读取通道数据，避免 exit-status 先到导致输出丢失。
								time.Sleep(20 * time.Millisecond)
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
								return
							case "pty-req", "shell":
								_ = req.Reply(true, nil)
							default:
								_ = req.Reply(false, nil)
							}
						}
					}()
				}
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

type uiClient struct {
	t    *testing.T
	base string
	http *http.Client
}

func newUIClient(t *testing.T, h http.Handler) *uiClient {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return &uiClient{t: t, base: ts.URL, http: &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
}

func (c *uiClient) get(path string) (int, string) {
	c.t.Helper()
	resp, err := c.http.Get(c.base + path)
	if err != nil {
		c.t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func (c *uiClient) post(path string, values url.Values) (int, string) {
	c.t.Helper()
	resp, err := c.http.PostForm(c.base+path, values)
	if err != nil {
		c.t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func (c *uiClient) csrfFrom(path string) string {
	c.t.Helper()
	code, body := c.get(path)
	if code != http.StatusOK {
		c.t.Fatalf("GET %s = %d，无法获取 CSRF token", path, code)
	}
	m := csrfRe.FindStringSubmatch(body)
	if len(m) < 2 {
		c.t.Fatalf("页面 %s 中找不到 CSRF token", path)
	}
	return m[1]
}

func TestUIFlowWithFakeSSH(t *testing.T) {
	host, port := startFakeSSHForUI(t)
	dir := t.TempDir()
	srv, err := New(Options{
		KnownHostsPath: filepath.Join(dir, "known_hosts"),
		ProfilesPath:   filepath.Join(dir, "profiles.json"),
		AuditPath:      filepath.Join(dir, "audit.log"),
		Version:        "test",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ui := newUIClient(t, srv.Handler())

	// 1. 首次连接：未知主机指纹，回到首页等待确认。
	token := ui.csrfFrom("/")
	code, _ := ui.post("/connect", url.Values{
		"csrf": {token}, "host": {host}, "port": {fmt.Sprint(port)},
		"user": {"tester"}, "password": {"secret"},
	})
	if code != http.StatusSeeOther {
		t.Fatalf("首次连接应 303，实际 %d", code)
	}
	code, home := ui.get("/")
	if code != http.StatusOK {
		t.Fatalf("首页状态码 %d", code)
	}
	if !strings.Contains(home, "trust-card") || !strings.Contains(home, "SHA256:") {
		t.Fatalf("应展示主机指纹确认卡片: %s", truncate(home, 500))
	}
	// 指纹确认表单应包含 trust_action=confirm_trust。
	if !strings.Contains(home, `name="trust_action"`) {
		t.Errorf("确认表单缺少 trust_action")
	}

	// 2. 确认指纹后建立连接并跳转总览。
	token = ui.csrfFrom("/")
	code, _ = ui.post("/connect", url.Values{"csrf": {token}, "trust_action": {"confirm_trust"}})
	if code != http.StatusSeeOther {
		t.Fatalf("确认指纹后应 303，实际 %d", code)
	}
	code, dash := ui.get("/dashboard")
	if code != http.StatusOK || !strings.Contains(dash, "总览") {
		t.Fatalf("总览页渲染失败: %d %s", code, truncate(dash, 300))
	}

	// 3. 各功能页均能渲染（fake 命令输出为 fake-ok，只验证不崩溃、不 500）。
	pages := map[string]string{
		"/ssh":      "SSH 加固",
		"/fail2ban": "Fail2ban",
		"/firewall": "防火墙",
		"/terminal": "命令终端",
		"/sftp":     "SFTP",
		"/audit":    "审计日志",
	}
	for path, want := range pages {
		code, body := ui.get(path)
		if code != http.StatusOK {
			t.Errorf("GET %s = %d（期望 200），页面: %s", path, code, truncate(body, 300))
			continue
		}
		if !strings.Contains(body, want) {
			t.Errorf("GET %s 页面缺少 %q", path, want)
		}
	}

	// 4. 终端执行命令（fake 服务器返回 fake-ok）。
	token = ui.csrfFrom("/terminal")
	code, out := ui.post("/terminal/run", url.Values{"csrf": {token}, "command": {"echo hi"}})
	if code != http.StatusOK || !strings.Contains(out, "fake-ok") {
		t.Errorf("终端执行失败: %d %s", code, out)
	}

	// 5. 审计日志记录了连接与终端操作，且不包含密码。
	code, audit := ui.get("/audit")
	if code != http.StatusOK {
		t.Fatalf("审计页状态码 %d", code)
	}
	for _, want := range []string{"connect", "terminal.run", "成功"} {
		if !strings.Contains(audit, want) {
			t.Errorf("审计页缺少 %q", want)
		}
	}
	if strings.Contains(audit, "secret") {
		t.Errorf("审计页泄露了密码")
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
