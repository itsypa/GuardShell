package ui

import (
	"bytes"
	"html/template"
	"strings"
	"testing"
	"time"

	"ssh-security-panel/internal/filemgr"
	"ssh-security-panel/internal/security"
)

// renderTemplate 以与 Server.templateFor 相同的方式解析并执行页面模板，
// 用于发现模板字段拼写错误等渲染期问题。
func renderTemplate(t *testing.T, page string, data any) string {
	t.Helper()
	files := []string{"templates/base.html", "templates/" + page + ".html"}
	tpl, err := template.New("base").Funcs(templateFuncs()).ParseFS(templateFS, files...)
	if err != nil {
		t.Fatalf("解析模板 %s 失败: %v", page, err)
	}
	var buf bytes.Buffer
	if err := tpl.ExecuteTemplate(&buf, "base", data); err != nil {
		t.Fatalf("渲染模板 %s 失败: %v", page, err)
	}
	out := buf.String()
	if !strings.Contains(out, "GuardShell") {
		t.Fatalf("模板 %s 输出异常: %q", page, out[:min(len(out), 200)])
	}
	return out
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func sampleBase(title, active, conn string) pageBase {
	return pageBase{
		Title:          title,
		Active:         active,
		CSRF:           "csrf-token",
		ConnLabel:      conn,
		Version:        "test",
		KnownHostsPath: "/tmp/known_hosts",
		Flashes: []flash{
			{Kind: "error", Title: "测试错误", Message: "错误详情", Steps: []string{"步骤 1"}, Warnings: []string{"警告 1"}},
		},
	}
}

func TestTemplatesRenderAllPages(t *testing.T) {
	base := sampleBase("连接服务器", "connect", "")

	// 连接页：先不显示 TOFU 卡片。
	out := renderTemplate(t, "connect", connectData{
		pageBase: base,
		Form:     connectForm{Host: "192.0.2.1", Port: 22, User: "root"},
		Profiles: []Profile{{Name: "测试", Host: "192.0.2.1", Port: 22, User: "root"}},
	})
	if !strings.Contains(out, "连接 SSH 服务器") {
		t.Errorf("连接页缺少表单标题")
	}
	if strings.Contains(out, "trust-card") {
		t.Errorf("未确认时不应显示指纹卡片")
	}

	// 连接页：TOFU 确认卡片。
	out = renderTemplate(t, "connect", connectData{
		pageBase:  base,
		ShowTrust: true,
		TrustHost: "192.0.2.1",
		TrustFP:   "SHA256:abc",
		TrustType: "ssh-ed25519",
	})
	if !strings.Contains(out, "SHA256:abc") {
		t.Errorf("TOFU 卡片缺少指纹")
	}

	page := func(title, active, conn string) pageBase {
		return sampleBase(title, active, conn)
	}

	renderTemplate(t, "dashboard", dashboardData{
		pageBase: page("总览", "dashboard", "root@192.0.2.1:22"),
		Info:     security.HostInfo{Hostname: "host1", OS: "Ubuntu 24.04", Kernel: "6.8", User: "root", IsRoot: true, SudoOK: true},
		SSH:      security.SSHStatus{DaemonActive: true, Ports: []int{22}, PasswordAuthentication: false, PubkeyAuthentication: true, PermitRootLogin: "no", Activation: "ssh.service"},
		F2B:      security.Fail2banStatus{Installed: true, Running: true, Version: "1.0.2", ServiceUnit: "fail2ban.service"},
		FW:       security.FirewallStatus{Kind: security.FirewallFirewalld, Active: true, Details: "firewalld 1.2"},
	})

	renderTemplate(t, "ssh", sshData{
		pageBase: page("SSH 加固", "ssh", "root@192.0.2.1:22"),
		Status: security.SSHStatus{
			DaemonActive: true, Ports: []int{22}, Activation: "ssh.service",
			PasswordAuthentication: false, PubkeyAuthentication: true, PermitRootLogin: "prohibit-password",
			Warnings: []string{"测试警告"},
		},
		Backups: []string{"/etc/ssh/sshd_config.guardshell-20261211-120000.bak"},
	})

	renderTemplate(t, "fail2ban", fail2banData{
		pageBase: page("Fail2ban", "fail2ban", "root@192.0.2.1:22"),
		Status: security.Fail2banStatus{
			Installed: true, Running: true, Version: "1.0.2",
			Whitelist: []string{"127.0.0.1/8"}, WhitelistIn: "sshd jail",
			Jails: []security.JailStatus{{
				Jail: "sshd", CurrentlyFailed: 1, TotalFailed: 3, CurrentlyBanned: 1, TotalBanned: 2,
				BannedIPs: []string{"203.0.113.5"},
				Params:    map[string]string{"maxretry": "5", "bantime": "1h", "findtime": "10m"},
			}},
		},
	})

	renderTemplate(t, "firewall", firewallData{
		pageBase: page("防火墙", "firewall", "root@192.0.2.1:22"),
		Status: security.FirewallStatus{
			Kind: security.FirewallFirewalld, Active: true, Details: "public (default)",
			PersistHint: "firewalld 会自动持久化",
			Blocked:     []security.FirewallRule{{Target: "203.0.113.5", IP: "203.0.113.5", Action: "block", Source: "firewalld", Permanent: true}},
			Allowed:     []security.FirewallRule{{Target: "198.51.100.0/24", IP: "198.51.100.0", Action: "allow", Source: "firewalld"}},
		},
	})

	renderTemplate(t, "terminal", terminalData{
		pageBase: page("命令终端", "terminal", "root@192.0.2.1:22"),
		Command:  "uptime",
		Output:   " 12:00:00 up 1 day",
		Failed:   false,
	})

	renderTemplate(t, "sftp", sftpData{
		pageBase: page("SFTP 文件浏览", "sftp", "root@192.0.2.1:22"),
		Path:     "/root",
		Parent:   "/",
		OK:       true,
		Entries: []filemgr.Entry{
			{Name: "logs", Path: "/root/logs", Mode: "drwxr-xr-x", IsDir: true, ModTime: time.Now()},
			{Name: "a.txt", Path: "/root/a.txt", Size: 1024, Mode: "-rw-r--r--", ModTime: time.Now()},
		},
	})
	renderTemplate(t, "sftp", sftpData{
		pageBase:  page("SFTP 文件预览", "sftp", "root@192.0.2.1:22"),
		Path:      "/etc/os-release",
		Previewed: true,
		OK:        true,
		Preview: &filemgr.Preview{
			Path: "/etc/os-release", Size: 128, Mode: "-rw-r--r--",
			ModTime: time.Now(), Text: "NAME=Ubuntu\nVERSION=24.04\n",
		},
	})

	renderTemplate(t, "audit", auditData{
		pageBase: base,
		Entries: []auditEntry{
			{Time: time.Now().Format(time.RFC3339), Action: "connect", Target: "root@192.0.2.1:22", User: "root", Outcome: "成功"},
			{Time: "2026-12-11T12:00:00+08:00", Action: "firewall.block", Target: "203.0.113.5", Outcome: "失败: 测试"},
		},
		Profiles: []Profile{{Name: "测试", Host: "192.0.2.1", Port: 22, User: "root"}},
	})
}
