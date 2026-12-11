package nativeui

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"ssh-security-panel/ui"
)

func TestHumanSize(t *testing.T) {
	cases := map[int64]string{
		0:                      "0 B",
		1023:                   "1023 B",
		1024:                   "1.0 KB",
		1536:                   "1.5 KB",
		1024 * 1024:            "1.0 MB",
		3 * 1024 * 1024 * 1024: "3.0 GB",
	}
	for in, want := range cases {
		if got := humanSize(in); got != want {
			t.Errorf("humanSize(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestProfileStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	store, err := newProfileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := store.List(); len(got) != 0 {
		t.Fatalf("初始列表应为空，得到 %+v", got)
	}
	p1 := ui.Profile{Name: "web-1", Host: "10.0.0.1", Port: 22, User: "deploy", KeyPath: "~/.ssh/id_ed25519"}
	if err := store.Save(p1); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(p1); err != nil {
		t.Fatalf("重复保存应覆盖而不是报错: %v", err)
	}
	list := store.List()
	if len(list) != 1 || list[0].Host != "10.0.0.1" {
		t.Fatalf("保存后列表不符: %+v", list)
	}
	if err := store.Save(ui.Profile{Name: "db-1", Host: "10.0.0.2", Port: 2222, User: "root"}); err != nil {
		t.Fatal(err)
	}
	if len(store.List()) != 2 {
		t.Fatalf("期望 2 条配置，得到 %d", len(store.List()))
	}
	if err := store.Delete("web-1"); err != nil {
		t.Fatal(err)
	}
	list = store.List()
	if len(list) != 1 || list[0].Name != "db-1" {
		t.Fatalf("删除后列表不符: %+v", list)
	}
	// POSIX 下文件权限应为 0600（Windows 的权限模型不同，跳过）。
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("profiles.json 权限 = %o, 期望 600", info.Mode().Perm())
		}
	}
}

func TestAuditLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	log := &auditLog{path: path}
	log.Add("ssh.connect", "10.0.0.1:22", "deploy", "ok")
	log.Add("ssh.change_port", "2222", "", "attempt")

	entries := log.Recent(10)
	if len(entries) != 2 {
		t.Fatalf("期望 2 条记录，得到 %d", len(entries))
	}
	if entries[0].Action != "ssh.change_port" {
		t.Errorf("Recent 应按时间倒序，得到 %+v", entries[0])
	}
	if entries[1].User != "deploy" || entries[1].Outcome != "ok" {
		t.Errorf("记录字段不符: %+v", entries[1])
	}
	if got := log.Recent(1); len(got) != 1 {
		t.Errorf("limit 未被遵守: %+v", got)
	}
	// 空路径时不应 panic。
	var nilLog *auditLog
	nilLog.Add("x", "y", "z", "ok")
	if len(nilLog.Recent(5)) != 0 {
		t.Error("空 auditLog 应返回空")
	}
}
