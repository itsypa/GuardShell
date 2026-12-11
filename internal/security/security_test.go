package security

import (
	"strings"
	"testing"
)

func TestValidatePort(t *testing.T) {
	valid := []int{1, 22, 2222, 65535}
	for _, p := range valid {
		if err := ValidatePort(p); err != nil {
			t.Errorf("ValidatePort(%d) 不应报错: %v", p, err)
		}
	}
	for _, p := range []int{-1, 0, 65536, 100000} {
		if err := ValidatePort(p); err == nil {
			t.Errorf("ValidatePort(%d) 应该报错", p)
		}
	}
}

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in       string
		display  string
		cidr     string
		ipv6     bool
		isRange  bool
		wantFail bool
	}{
		{"1.2.3.4", "1.2.3.4", "1.2.3.4/32", false, false, false},
		{" 1.2.3.4 ", "1.2.3.4", "1.2.3.4/32", false, false, false},
		{"10.0.0.0/8", "10.0.0.0/8", "10.0.0.0/8", false, true, false},
		{"10.1.2.3/8", "10.0.0.0/8", "10.0.0.0/8", false, true, false},
		{"2001:db8::1", "2001:db8::1", "2001:db8::1/128", true, false, false},
		{"2001:db8::/32", "2001:db8::/32", "2001:db8::/32", true, true, false},
		{"", "", "", false, false, true},
		{"not-an-ip", "", "", false, false, true},
		{"1.2.3.4/33", "", "", false, false, true},
		{"1.2.3.4; rm -rf /", "", "", false, false, true},
		{"1.2.3.4 5.6.7.8", "", "", false, false, true},
	}
	for _, tc := range cases {
		got, err := ParseTarget(tc.in)
		if tc.wantFail {
			if err == nil {
				t.Errorf("ParseTarget(%q) 应该报错，实际得到 %+v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseTarget(%q) 报错: %v", tc.in, err)
			continue
		}
		if got.Display != tc.display || got.CIDR != tc.cidr || got.IPv6 != tc.ipv6 || got.Range != tc.isRange {
			t.Errorf("ParseTarget(%q) = %+v，期望 display=%q cidr=%q ipv6=%v range=%v",
				tc.in, got, tc.display, tc.cidr, tc.ipv6, tc.isRange)
		}
	}
}

func TestValidateJail(t *testing.T) {
	for _, ok := range []string{"sshd", "nginx-http-auth", "my_jail.1"} {
		if err := ValidateJail(ok); err != nil {
			t.Errorf("ValidateJail(%q) 不应报错: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "sshd; reboot", "a b", "jail`id`"} {
		if err := ValidateJail(bad); err == nil {
			t.Errorf("ValidateJail(%q) 应该报错", bad)
		}
	}
}

func TestValidateFail2banParamAndValue(t *testing.T) {
	if err := ValidateFail2banParam("bantime"); err != nil {
		t.Errorf("bantime 应该是合法参数: %v", err)
	}
	if err := ValidateFail2banParam("action"); err == nil {
		t.Error("action 不应被允许")
	}

	cases := []struct {
		param, value string
		wantFail     bool
	}{
		{"bantime", "1h", false},
		{"bantime", "-1", false},
		{"findtime", "600", false},
		{"maxretry", "5", false},
		{"maxretry", "1h", true},
		{"maxretry", "9999999", true},
		{"bantime", "1h; rm -rf /", true},
		{"bantime", "", true},
	}
	for _, tc := range cases {
		err := ValidateFail2banValue(tc.param, tc.value)
		if tc.wantFail && err == nil {
			t.Errorf("ValidateFail2banValue(%q,%q) 应该报错", tc.param, tc.value)
		}
		if !tc.wantFail && err != nil {
			t.Errorf("ValidateFail2banValue(%q,%q) 报错: %v", tc.param, tc.value, err)
		}
	}
}

func TestExtractPorts(t *testing.T) {
	// 模拟 ss -tln 输出中的地址列。
	text := "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n" +
		"LISTEN 0 128 [::]:2222 [::]:*\n" +
		"LISTEN 0 128 127.0.0.1:631 0.0.0.0:*\n" +
		"LISTEN 0 128 [::1]:2222 [::]:*\n"
	got := extractPorts(text)
	want := []int{22, 631, 2222}
	if len(got) != len(want) {
		t.Fatalf("extractPorts = %v，期望 %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("extractPorts = %v，期望 %v", got, want)
		}
	}
}

func TestEffFirstAndEffBool(t *testing.T) {
	eff := map[string][]string{
		"passwordauthentication": {"no"},
		"permitrootlogin":        {"prohibit-password"},
	}
	if v, ok := effFirst(eff, "PasswordAuthentication"); !ok || v != "no" {
		t.Errorf("effFirst = %q,%v", v, ok)
	}
	if b, ok := effBool(eff, "PasswordAuthentication"); !ok || b {
		t.Errorf("effBool = %v,%v", b, ok)
	}
	if _, ok := effBool(eff, "x11forwarding"); ok {
		t.Error("缺失键不应返回 ok")
	}
}

func TestParseSSHDConfig(t *testing.T) {
	text := `# 注释
Port 22
PasswordAuthentication yes
Match User git
    PasswordAuthentication no
    AllowTcpForwarding yes
`
	dirs := parseSSHDConfig(text)
	if len(dirs) != 4 {
		t.Fatalf("解析出 %d 条指令，期望 4: %+v", len(dirs), dirs)
	}
	if v, ok := globalFirst(dirs, "port"); !ok || v != "22" {
		t.Errorf("全局 Port = %q,%v", v, ok)
	}
	// Match 之前的全局 PasswordAuthentication 优先。
	if v, ok := globalFirst(dirs, "PasswordAuthentication"); !ok || v != "yes" {
		t.Errorf("全局 PasswordAuthentication = %q,%v", v, ok)
	}
	// Match 内的指令必须被标记，避免被误改。
	if !dirs[2].InMatch || dirs[2].Value != "no" {
		t.Errorf("Match 内指令解析错误: %+v", dirs[2])
	}
}

func TestApplyPortToConfig(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
	}{
		{
			name: "替换现有端口",
			in:   "Port 22\nPasswordAuthentication yes\n",
			want: []string{"Port 2222", "PasswordAuthentication yes"},
		},
		{
			name: "注释重复端口",
			in:   "Port 22\nPort 22\n",
			want: []string{"Port 2222", "# GuardShell: 已注释重复的 Port 指令 -> Port 22"},
		},
		{
			name: "缺失时追加",
			in:   "# 仅注释\n",
			want: []string{"# 仅注释", "Port 2222"},
		},
		{
			name: "Match 块内端口不动",
			in:   "Port 22\nMatch User git\nPort 3333\n",
			want: []string{"Port 2222", "Match User git", "Port 3333"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := applyPortToConfig(tc.in, 2222)
			lines := strings.Split(strings.TrimSpace(got), "\n")
			if len(lines) != len(tc.want) {
				t.Fatalf("结果 = %q", got)
			}
			for i := range tc.want {
				if strings.TrimSpace(lines[i]) != tc.want[i] {
					t.Errorf("行 %d = %q，期望 %q（完整结果 %q）", i, lines[i], tc.want[i], got)
				}
			}
		})
	}
}

func TestApplyDirectiveToConfig(t *testing.T) {
	out := applyDirectiveToConfig("PasswordAuthentication yes\nPasswordAuthentication yes\n", "PasswordAuthentication", "no")
	if !strings.HasPrefix(out, "PasswordAuthentication no") {
		t.Errorf("未写入新值: %q", out)
	}
	if strings.Count(out, "\nPasswordAuthentication yes") != 0 {
		t.Errorf("旧的重复指令未被注释: %q", out)
	}
	if !strings.Contains(out, "已注释") {
		t.Errorf("缺少重复指令注释: %q", out)
	}

	// 不存在时插入到 Match 之前。
	out = applyDirectiveToConfig("Match User git\nX11Forwarding yes\n", "PubkeyAuthentication", "no")
	idxMatch := strings.Index(out, "Match User git")
	idxNew := strings.Index(out, "PubkeyAuthentication no")
	if idxNew < 0 || idxNew > idxMatch {
		t.Errorf("新指令应插入到 Match 之前: %q", out)
	}

	// 重复应用结果稳定。
	once := applyDirectiveToConfig("PermitRootLogin yes\n", "PermitRootLogin", "no")
	twice := applyDirectiveToConfig(once, "PermitRootLogin", "no")
	if once != twice {
		t.Errorf("重复应用不幂等:\n%q\n%q", once, twice)
	}
}

func TestMergeINISection(t *testing.T) {
	content := `[DEFAULT]
ignoreip = 127.0.0.1/8
bantime = 600

[sshd]
maxretry = 3

[nginx]
enabled = true
`
	out := mergeINISection(content, "sshd", map[string]string{"bantime": "1h", "maxretry": "5"})
	if !strings.Contains(out, "maxretry = 5") {
		t.Errorf("maxretry 未更新: %q", out)
	}
	if !strings.Contains(out, "bantime = 1h") {
		t.Errorf("bantime 未写入: %q", out)
	}
	// DEFAULT 节中的 bantime 不应被改动。
	if !strings.Contains(out, "bantime = 600") {
		t.Errorf("DEFAULT 节被误改: %q", out)
	}
	// nginx 节应保留在原位置之后。
	if strings.Index(out, "bantime = 1h") > strings.Index(out, "[nginx]") {
		t.Errorf("新键应插入 sshd 节内: %q", out)
	}

	// 新节追加。
	out = mergeINISection("[DEFAULT]\nfoo = bar\n", "sshd", map[string]string{"enabled": "true"})
	if !strings.Contains(out, "[sshd]") || !strings.Contains(out, "enabled = true") {
		t.Errorf("未追加新节: %q", out)
	}

	// 空内容。
	out = mergeINISection("", "sshd", map[string]string{"bantime": "1h"})
	if !strings.Contains(out, "[sshd]") || !strings.Contains(out, "bantime = 1h") {
		t.Errorf("空文件合并失败: %q", out)
	}
}

func TestParseJailStatus(t *testing.T) {
	raw := `Status for the jail: sshd
|- Filter
|  |- Currently failed:	2
|  |- Total failed:	10
|  ` + "`" + `- File list:	/var/log/auth.log
` + "`" + `- Actions
   |- Currently banned:	1
   |- Total banned:	3
   ` + "`" + `- Banned IP list:	5.6.7.8 1.2.3.4
`
	st := parseJailStatus("sshd", raw)
	if st.Jail != "sshd" || st.CurrentlyFailed != 2 || st.TotalFailed != 10 ||
		st.CurrentlyBanned != 1 || st.TotalBanned != 3 {
		t.Errorf("解析结果错误: %+v", st)
	}
	if len(st.BannedIPs) != 2 || st.BannedIPs[0] != "1.2.3.4" || st.BannedIPs[1] != "5.6.7.8" {
		t.Errorf("banned IP 解析错误: %v", st.BannedIPs)
	}
}

func TestParseIPList(t *testing.T) {
	got := parseIPList("1.2.3.4, 5.6.7.8  2001:db8::1")
	want := []string{"1.2.3.4", "2001:db8::1", "5.6.7.8"}
	if len(got) != len(want) {
		t.Fatalf("parseIPList = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("parseIPList = %v，期望 %v", got, want)
		}
	}
}

func TestNewRule(t *testing.T) {
	r := newRule("1.2.3.4/32", "block", "firewalld", true)
	if r.Target != "1.2.3.4" || r.IP != "1.2.3.4" || r.Action != "block" || r.Source != "firewalld" || !r.Permanent {
		t.Errorf("newRule 结果错误: %+v", r)
	}
	r = newRule("10.0.0.0/8", "allow", "iptables", false)
	if r.Target != "10.0.0.0/8" || r.IP != "10.0.0.0" || r.Permanent {
		t.Errorf("newRule 网段结果错误: %+v", r)
	}
}
