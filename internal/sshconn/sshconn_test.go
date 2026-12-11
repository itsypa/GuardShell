package sshconn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfigNormalized(t *testing.T) {
	cfg := Config{Host: " [::1] ", User: " root ", Password: "x"}
	got := cfg.Normalized()
	if got.Host != "::1" {
		t.Errorf("Host = %q，期望 ::1", got.Host)
	}
	if got.User != "root" {
		t.Errorf("User = %q", got.User)
	}
	if got.Port != DefaultPort {
		t.Errorf("Port = %d，期望 %d", got.Port, DefaultPort)
	}
	if got.Timeout != DefaultTimeout {
		t.Errorf("Timeout = %v，期望 %v", got.Timeout, DefaultTimeout)
	}
	if got.KnownHostsPath == "" {
		t.Error("KnownHostsPath 不应为空")
	}

	cfg = Config{Host: "example.com", Port: 2200, Timeout: 5 * time.Second}
	got = cfg.Normalized()
	if got.Port != 2200 || got.Timeout != 5*time.Second {
		t.Errorf("显式值被覆盖: %+v", got)
	}
}

func TestConfigValidate(t *testing.T) {
	keyDir := t.TempDir()
	keyPath := filepath.Join(keyDir, "id_ed25519")
	if err := os.WriteFile(keyPath, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}

	base := Config{Host: "example.com", Port: 22, User: "root", Password: "secret"}
	if err := base.Validate(); err != nil {
		t.Errorf("合法配置不应报错: %v", err)
	}

	bad := []Config{
		{}, // 全部为空
		{Host: "bad host", Port: 22, User: "root", Password: "x"}, // 非法主机名
		{Host: "example.com", Port: 0, User: "root", Password: "x"},
		{Host: "example.com", Port: 70000, User: "root", Password: "x"},
		{Host: "example.com", Port: 22, User: "root"},
		{Host: "example.com", Port: 22, User: "ro ot", Password: "x"},
		{Host: "example.com", Port: 22, User: "root", KeyPath: filepath.Join(keyDir, "missing")},
		{Host: "example.com", Port: 22, User: "root", KeyPath: keyDir},
	}
	for i, cfg := range bad {
		if err := cfg.Validate(); err == nil {
			t.Errorf("第 %d 个非法配置应该报错: %+v", i, cfg)
		}
	}

	// 仅私钥也可通过校验。
	if err := (Config{Host: "example.com", Port: 22, User: "root", KeyPath: keyPath}).Validate(); err != nil {
		t.Errorf("私钥配置不应报错: %v", err)
	}
}

func TestConfigAddressAndLabel(t *testing.T) {
	cfg := Config{Host: "::1", Port: 2222, User: "root"}.Normalized()
	if got := cfg.Address(); got != "[::1]:2222" {
		t.Errorf("Address = %q", got)
	}
	if got := cfg.Label(); got != "root@::1:2222" {
		t.Errorf("Label = %q", got)
	}
}

func TestConfigKey(t *testing.T) {
	base := Config{Host: "h", Port: 22, User: "root", Password: "secret"}.Normalized()
	k1 := configKey(base)
	if k1 != configKey(base) {
		t.Error("相同配置应产生相同 key")
	}
	if k1 == "" {
		t.Error("key 不应为空")
	}
	// 密码以摘要形式参与，不应出现明文。
	if strings.Contains(k1, "secret") {
		t.Error("key 中不应包含明文密码")
	}
	other := base
	other.Password = "secret2"
	if configKey(other) == k1 {
		t.Error("不同密码应产生不同 key")
	}
	keyAuth := base
	keyAuth.Password = ""
	keyAuth.KeyPath = "/tmp/key"
	if configKey(keyAuth) == k1 {
		t.Error("不同认证方式应产生不同 key")
	}
}
