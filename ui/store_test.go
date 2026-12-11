package ui

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProfileStoreLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profiles.json")
	store, err := newProfileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := store.List(); len(got) != 0 {
		t.Fatalf("初始列表应为空: %+v", got)
	}

	if err := store.Save(Profile{Name: "web", Host: "10.0.0.1", Port: 22, User: "root"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(Profile{Name: "db", Host: "10.0.0.2", Port: 2222, User: "admin"}); err != nil {
		t.Fatal(err)
	}
	// 同名重复保存应覆盖而不是新增。
	if err := store.Save(Profile{Name: "web", Host: "10.0.0.3", Port: 2200, User: "root"}); err != nil {
		t.Fatal(err)
	}

	list := store.List()
	if len(list) != 2 {
		t.Fatalf("期望 2 条配置，实际 %d: %+v", len(list), list)
	}
	// 列表按名称排序。
	if list[0].Name != "db" || list[1].Name != "web" {
		t.Errorf("排序错误: %+v", list)
	}
	if list[1].Host != "10.0.0.3" || list[1].Port != 2200 {
		t.Errorf("覆盖保存失败: %+v", list[1])
	}

	// 换一个实例读取，验证已落盘。
	reloaded, err := newProfileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.List(); len(got) != 2 {
		t.Errorf("重新加载失败: %+v", got)
	}

	if err := store.Delete("web"); err != nil {
		t.Fatal(err)
	}
	if got := store.List(); len(got) != 1 || got[0].Name != "db" {
		t.Errorf("删除失败: %+v", got)
	}
}

func TestProfileStoreRejectsEmptyName(t *testing.T) {
	store, err := newProfileStore(filepath.Join(t.TempDir(), "p.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(Profile{Name: "   ", Host: "h"}); err == nil {
		t.Error("空名称应报错")
	}
}

func TestAuditLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	log, err := newAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	log.Add(auditEntry{Action: "测试", Target: "1.2.3.4", User: "root", Outcome: "成功"})
	log.Add(auditEntry{Action: "改端口", Target: "1.2.3.4:22", User: "root", Outcome: "成功"})

	entries := log.Recent(10)
	if len(entries) != 2 {
		t.Fatalf("期望 2 条审计，实际 %d", len(entries))
	}
	// 最新在前。
	if entries[0].Action != "改端口" {
		t.Errorf("顺序错误: %+v", entries)
	}
	for _, e := range entries {
		if e.Time == "" {
			t.Error("审计记录缺少时间")
		}
	}
	// 只取最近 1 条。
	one := log.Recent(1)
	if len(one) != 1 || one[0].Action != "改端口" {
		t.Errorf("Recent(1) = %+v", one)
	}
}

func TestTemplateFuncs(t *testing.T) {
	funcs := templateFuncs()
	timefmt := funcs["timefmt"].(func(any) string)

	if got := timefmt(""); got != "—" {
		t.Errorf("空字符串 = %q", got)
	}
	if got := timefmt(time.Time{}); got != "—" {
		t.Errorf("零值时间 = %q", got)
	}
	got := timefmt("2026-01-02T03:04:05Z")
	if !strings.Contains(got, "2026") || strings.Contains(got, "T") {
		t.Errorf("RFC3339 时间格式化错误: %q", got)
	}
	if got := timefmt("不是时间"); got != "不是时间" {
		t.Errorf("无法解析的字符串应原样返回: %q", got)
	}

	ports := funcs["ports"].(func([]int) string)
	if got := ports([]int{22, 2222}); got != "22, 2222" {
		t.Errorf("ports = %q", got)
	}
	if got := ports(nil); got != "—" {
		t.Errorf("空 ports = %q", got)
	}

	yesno := funcs["yesno"].(func(bool) string)
	if yesno(true) != "是" || yesno(false) != "否" {
		t.Error("yesno 错误")
	}
}
