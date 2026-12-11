package sshconn

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// startFakeSSH 启动一个最小可用的 SSH 服务器，用于验证连接、TOFU 与命令执行。
// 它只接受密码 "secret"，任何 exec 请求都返回 "fake-ok"。
func startFakeSSH(t *testing.T) (host string, port int, hostKey ssh.PublicKey) {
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
			go serveFakeSSH(conn, cfg)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, signer.PublicKey()
}

func serveFakeSSH(conn net.Conn, cfg *ssh.ServerConfig) {
	sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)

	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "仅支持 session")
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
}

func TestManagerConnectTOFUAndExec(t *testing.T) {
	host, port, hostKey := startFakeSSH(t)
	kh := filepath.Join(t.TempDir(), "known_hosts")

	m := NewManager(ManagerOptions{KnownHostsPath: kh, OperationTimeout: 5 * time.Second})
	base := Config{Host: host, Port: port, User: "tester", Password: "secret"}

	// 首次连接：主机密钥未知，必须拒绝并给出指纹。
	_, err := m.Connect(base)
	if err == nil {
		t.Fatal("未知主机密钥时不应建立连接")
	}
	var unknown *UnknownHostKeyError
	if !errors.As(err, &unknown) {
		t.Fatalf("期望 UnknownHostKeyError，实际: %v", err)
	}
	if unknown.Fingerprint != ssh.FingerprintSHA256(hostKey) {
		t.Errorf("指纹不匹配: %q != %q", unknown.Fingerprint, ssh.FingerprintSHA256(hostKey))
	}
	if unknown.KeyType != hostKey.Type() {
		t.Errorf("密钥类型不匹配: %q", unknown.KeyType)
	}
	// 未确认前不应写入 known_hosts。
	if data, _ := os.ReadFile(kh); len(data) != 0 {
		t.Errorf("确认前 known_hosts 不应有内容: %q", data)
	}

	// 用户确认指纹后重试：连接成功，命令可执行。
	trusted := base
	trusted.TrustNewHostKey = true
	conn, err := m.Connect(trusted)
	if err != nil {
		t.Fatalf("确认指纹后连接失败: %v", err)
	}
	out, err := conn.Executor.Run("echo hi")
	if err != nil {
		t.Fatalf("执行命令失败: %v", err)
	}
	if !strings.Contains(string(out), "fake-ok") {
		t.Errorf("命令输出 = %q", out)
	}
	if data, _ := os.ReadFile(kh); !strings.Contains(string(data), host) {
		t.Errorf("known_hosts 未写入: %q", data)
	}

	// 相同凭据复用缓存连接。
	again, err := m.Connect(trusted)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != conn.ID {
		t.Error("相同配置应复用连接")
	}

	// 密码错误必须失败，且错误信息不包含密码明文。
	wrong := base
	wrong.Password = "wrong-password-xyz"
	_, err = m.Connect(wrong)
	if err == nil {
		t.Fatal("错误密码不应连接成功")
	}
	if strings.Contains(err.Error(), "wrong-password-xyz") {
		t.Errorf("错误信息泄露了密码: %v", err)
	}
}

func TestManagerDetectsHostKeyMismatch(t *testing.T) {
	host, port, _ := startFakeSSH(t)
	kh := filepath.Join(t.TempDir(), "known_hosts")

	// 预置一条完全不同的主机密钥。
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := ssh.NewSignerFromKey(otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	line := knownhosts.Line([]string{knownhosts.Normalize(fmt.Sprintf("%s:%d", host, port))}, otherSigner.PublicKey())
	if err := os.WriteFile(kh, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	m := NewManager(ManagerOptions{KnownHostsPath: kh, OperationTimeout: 5 * time.Second})
	cfg := Config{Host: host, Port: port, User: "tester", Password: "secret", TrustNewHostKey: true}
	_, err = m.Connect(cfg)
	if err == nil {
		t.Fatal("主机密钥不匹配时必须拒绝连接")
	}
	var mismatch *HostKeyMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("期望 HostKeyMismatchError，实际: %v", err)
	}
	if len(mismatch.Known) == 0 {
		t.Error("应报告已保存的旧指纹")
	}
}
