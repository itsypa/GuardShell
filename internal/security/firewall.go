package security

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
)

// FirewallKind 表示远端使用的防火墙实现。
type FirewallKind string

const (
	FirewallFirewalld FirewallKind = "firewalld"
	FirewallUFW       FirewallKind = "ufw"
	FirewallIPTables  FirewallKind = "iptables"
	FirewallNone      FirewallKind = "none"
)

// FirewallRule 是一条由 GuardShell 管理的规则。
type FirewallRule struct {
	Target    string // 原始写法（单 IP 不带前缀）
	IP        string // 规范化后的地址
	Action    string // block / allow
	Source    string // 规则来源描述
	Permanent bool
}

// FirewallStatus 是防火墙状态快照。
type FirewallStatus struct {
	Kind        FirewallKind
	Active      bool
	Details     string
	Blocked     []FirewallRule
	Allowed     []FirewallRule
	PersistHint string
	Warnings    []string
}

const (
	commentBlock = "GuardShell:block"
	commentAllow = "GuardShell:allow"
)

// --- 探测 ---

func firewalldRunning(r Runner) bool {
	if !commandExists(r, "firewall-cmd") {
		return false
	}
	out, err := run(r, "sudo -n firewall-cmd --state 2>&1")
	return err == nil && strings.Contains(strings.ToLower(out), "running")
}

func ufwActive(r Runner) bool {
	if !commandExists(r, "ufw") {
		return false
	}
	out, err := run(r, "LC_ALL=C sudo -n ufw status 2>&1")
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(out), "status: active")
}

func iptablesAvailable(r Runner) bool {
	if !commandExists(r, "iptables") {
		return false
	}
	_, err := run(r, "sudo -n iptables -w 5 -S INPUT 2>&1")
	return err == nil
}

func ip6tablesAvailable(r Runner) bool {
	if !commandExists(r, "ip6tables") {
		return false
	}
	_, err := run(r, "sudo -n ip6tables -w 5 -S INPUT 2>&1")
	return err == nil
}

// DetectFirewall 按 firewalld > ufw > iptables 的顺序探测当前生效的防火墙。
func DetectFirewall(r Runner) (FirewallStatus, error) {
	st := FirewallStatus{Kind: FirewallNone}
	switch {
	case firewalldRunning(r):
		st.Kind = FirewallFirewalld
		st.Active = true
		st.Details = "firewalld 正在运行"
	case ufwActive(r):
		st.Kind = FirewallUFW
		st.Active = true
		st.Details = "ufw 已启用"
	case iptablesAvailable(r):
		st.Kind = FirewallIPTables
		st.Active = true
		st.Details = "使用 iptables 直接管理 INPUT 链"
	default:
		st.Kind = FirewallNone
		st.Details = "未检测到 firewalld / ufw / iptables，IP 黑名单功能不可用"
		return st, nil
	}

	rules, err := ListFirewallRules(r)
	if err != nil {
		st.Warnings = append(st.Warnings, "读取现有规则失败: "+err.Error())
	}
	st.Blocked = rules.Blocked
	st.Allowed = rules.Allowed
	st.PersistHint = persistHint(st.Kind, r)
	return st, nil
}

func persistHint(kind FirewallKind, r Runner) string {
	switch kind {
	case FirewallFirewalld:
		return "firewalld 的 --permanent 规则会写入磁盘，重启后仍然生效"
	case FirewallUFW:
		return "ufw 的规则会写入 /etc/ufw，重启后仍然生效"
	case FirewallIPTables:
		if commandExists(r, "netfilter-persistent") {
			return "将通过 netfilter-persistent save 持久化"
		}
		if _, ok := remoteFileExists(r, "/etc/iptables"); ok {
			return "将保存到 /etc/iptables/rules.v4 / rules.v6"
		}
		return "警告：未找到 netfilter-persistent 或 /etc/iptables，iptables 规则重启后会丢失"
	default:
		return ""
	}
}

func remoteFileExists(r Runner, path string) (bool, bool) {
	out, err := run(r, "test -e "+shellQuote(path)+" && echo yes || echo no")
	if err != nil {
		return false, false
	}
	return strings.TrimSpace(out) == "yes", true
}

// firewallSessionIP 返回当前 SSH 会话的客户端 IP。
func firewallSessionIP(r Runner) string {
	out, err := r.Run(`echo "$SSH_CONNECTION"`)
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func targetContains(t Target, ip string) bool {
	if t.Host == ip {
		return true
	}
	if !t.Range {
		return false
	}
	_, network, err := net.ParseCIDR(t.CIDR)
	if err != nil {
		return false
	}
	parsed := net.ParseIP(ip)
	return parsed != nil && network.Contains(parsed)
}

// --- 规则查询 ---

// ListFirewallRules 返回 GuardShell 管理的封禁与放行规则。
func ListFirewallRules(r Runner) (FirewallStatus, error) {
	st := FirewallStatus{Kind: FirewallNone}
	kind, err := detectKind(r)
	if err != nil {
		return st, err
	}
	st.Kind = kind
	switch kind {
	case FirewallFirewalld:
		blocked, allowed, err := listFirewalldRules(r)
		if err != nil {
			return st, err
		}
		st.Blocked, st.Allowed = blocked, allowed
	case FirewallUFW:
		blocked, allowed, err := listUFWRules(r)
		if err != nil {
			return st, err
		}
		st.Blocked, st.Allowed = blocked, allowed
	case FirewallIPTables:
		blocked, allowed, err := listIPTablesRules(r)
		if err != nil {
			return st, err
		}
		st.Blocked, st.Allowed = blocked, allowed
	}
	return st, nil
}

func detectKind(r Runner) (FirewallKind, error) {
	switch {
	case firewalldRunning(r):
		return FirewallFirewalld, nil
	case ufwActive(r):
		return FirewallUFW, nil
	case iptablesAvailable(r):
		return FirewallIPTables, nil
	}
	return FirewallNone, errors.New("未检测到可用的防火墙（firewalld / ufw / iptables）")
}

// --- firewalld ---

func listFirewalldRules(r Runner) ([]FirewallRule, []FirewallRule, error) {
	out, err := run(r, "sudo -n firewall-cmd --permanent --list-rich-rules 2>&1")
	if err != nil {
		return nil, nil, fmt.Errorf("读取 firewalld rich rules 失败: %w", err)
	}
	var blocked, allowed []FirewallRule
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		source := firewalldRuleSource(line)
		if source == "" {
			continue
		}
		switch {
		case strings.HasSuffix(line, "drop"):
			blocked = append(blocked, newRule(source, "block", "firewalld rich rule", true))
		case strings.HasSuffix(line, "accept"):
			allowed = append(allowed, newRule(source, "allow", "firewalld rich rule", true))
		}
	}

	// trusted 区域的 source 也视为放行（白名单）。
	if out, err := run(r, "sudo -n firewall-cmd --permanent --zone=trusted --list-sources 2>&1"); err == nil {
		for _, s := range strings.Fields(out) {
			if s != "" && net.ParseIP(strings.SplitN(s, "/", 2)[0]) != nil {
				allowed = append(allowed, newRule(s, "allow", "firewalld trusted zone", true))
			}
		}
	}
	sortRules(blocked)
	sortRules(allowed)
	return dedupe(blocked), dedupe(allowed), nil
}

var firewalldSourceRe = regexp.MustCompile(`source address="([^"]+)"`)

func firewalldRuleSource(line string) string {
	if m := firewalldSourceRe.FindStringSubmatch(line); len(m) == 2 {
		return m[1]
	}
	return ""
}

func firewalldFamily(cidr string) string {
	if strings.Contains(cidr, ":") {
		return "ipv6"
	}
	return "ipv4"
}

func firewalldBlockRule(cidr string) string {
	return fmt.Sprintf(`rule family="%s" source address="%s" drop`, firewalldFamily(cidr), cidr)
}

func firewalldAllowRule(cidr string) string {
	return fmt.Sprintf(`rule family="%s" source address="%s" accept`, firewalldFamily(cidr), cidr)
}

// --- ufw ---

var ufwRuleRe = regexp.MustCompile(`^\[\s*(\d+)\]\s+(\S+)\s+(DENY|ALLOW)(?:\s+IN)?\s+(\S+)(?:\s+#\s*(.+))?$`)

func listUFWRules(r Runner) ([]FirewallRule, []FirewallRule, error) {
	out, err := run(r, "LC_ALL=C sudo -n ufw status numbered 2>&1")
	if err != nil {
		return nil, nil, fmt.Errorf("读取 ufw 规则失败: %w", err)
	}
	var blocked, allowed []FirewallRule
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		m := ufwRuleRe.FindStringSubmatch(line)
		if len(m) == 0 {
			continue
		}
		comment := ""
		if len(m) > 5 {
			comment = strings.TrimSpace(m[5])
		}
		from := m[4]
		// 只管理带 GuardShell 注释的规则，避免误删用户自己的规则。
		switch {
		case strings.Contains(comment, commentBlock):
			blocked = append(blocked, newRule(from, "block", "ufw "+comment, true))
		case strings.Contains(comment, commentAllow):
			allowed = append(allowed, newRule(from, "allow", "ufw "+comment, true))
		}
	}
	sortRules(blocked)
	sortRules(allowed)
	return dedupe(blocked), dedupe(allowed), nil
}

// --- iptables ---

type iptRule struct {
	Index int
	Line  string
}

// iptablesInputRules 解析 iptables -S INPUT，Index 即 -D 所需的规则序号。
func iptablesInputRules(r Runner, v6 bool) ([]iptRule, error) {
	bin := "iptables"
	if v6 {
		bin = "ip6tables"
	}
	out, err := run(r, "sudo -n "+bin+" -w 5 -S INPUT 2>&1")
	if err != nil {
		return nil, fmt.Errorf("读取 %s INPUT 链失败: %w", bin, err)
	}
	var rules []iptRule
	idx := 0
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-A INPUT") {
			continue
		}
		idx++
		rules = append(rules, iptRule{Index: idx, Line: line})
	}
	return rules, nil
}

var iptSourceRe = regexp.MustCompile(`-s\s+(\S+)`)

func listIPTablesRules(r Runner) ([]FirewallRule, []FirewallRule, error) {
	var blocked, allowed []FirewallRule
	for _, v6 := range []bool{false, true} {
		if v6 && !ip6tablesAvailable(r) {
			continue
		}
		rules, err := iptablesInputRules(r, v6)
		if err != nil {
			if v6 {
				continue
			}
			return nil, nil, err
		}
		for _, rule := range rules {
			src := ""
			if m := iptSourceRe.FindStringSubmatch(rule.Line); len(m) == 2 {
				src = m[1]
			}
			if src == "" {
				continue
			}
			kind := "iptables"
			if v6 {
				kind = "ip6tables"
			}
			switch {
			case strings.Contains(rule.Line, commentBlock) && strings.HasSuffix(rule.Line, "DROP"):
				blocked = append(blocked, newRule(src, "block", kind+" INPUT", false))
			case strings.Contains(rule.Line, commentAllow) && strings.HasSuffix(rule.Line, "ACCEPT"):
				allowed = append(allowed, newRule(src, "allow", kind+" INPUT", false))
			}
		}
	}
	sortRules(blocked)
	sortRules(allowed)
	return dedupe(blocked), dedupe(allowed), nil
}

func newRule(target, action, source string, permanent bool) FirewallRule {
	ip := strings.SplitN(target, "/", 2)[0]
	return FirewallRule{
		Target:    displayTarget(target),
		IP:        ip,
		Action:    action,
		Source:    source,
		Permanent: permanent,
	}
}

func displayTarget(cidr string) string {
	if strings.HasSuffix(cidr, "/32") || strings.HasSuffix(cidr, "/128") {
		return strings.SplitN(cidr, "/", 2)[0]
	}
	if !strings.Contains(cidr, "/") && net.ParseIP(cidr) != nil {
		return cidr
	}
	return cidr
}

func sortRules(rules []FirewallRule) {
	sort.Slice(rules, func(i, j int) bool { return rules[i].Target < rules[j].Target })
}

func dedupe(rules []FirewallRule) []FirewallRule {
	seen := map[string]bool{}
	out := make([]FirewallRule, 0, len(rules))
	for _, r := range rules {
		key := r.Action + "|" + r.Target
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, r)
	}
	return out
}

// --- 公共校验 ---

func guardAgainstSelf(r Runner, t Target, force bool) error {
	sess := firewallSessionIP(r)
	if sess == "" {
		return nil
	}
	if targetContains(t, sess) {
		if force {
			return nil
		}
		return fmt.Errorf("目标 %s 包含当前 SSH 会话来源 IP %s，操作会立即断开你的连接；如确认继续请勾选强制", t.String(), sess)
	}
	return nil
}

func guardWhitelistConflict(r Runner, t Target, action string) error {
	rules, err := ListFirewallRules(r)
	if err != nil {
		return nil // 读不到规则时不做冲突判断，交给后端执行
	}
	if action == "block" {
		for _, rule := range rules.Allowed {
			at, err := ParseTarget(rule.Target)
			if err == nil && (at.CIDR == t.CIDR || targetContains(at, t.Host)) {
				return fmt.Errorf("%s 在白名单中，请先移除白名单再封禁", t.String())
			}
		}
	} else {
		for _, rule := range rules.Blocked {
			at, err := ParseTarget(rule.Target)
			if err == nil && (at.CIDR == t.CIDR || targetContains(at, t.Host)) {
				return fmt.Errorf("%s 在黑名单中，请先解除封禁再放行", t.String())
			}
		}
	}
	return nil
}

// --- 封禁 / 解封 ---

// BlockIP 按当前防火墙类型封禁 IP 或网段。
func BlockIP(r Runner, ip string, force bool) (*Result, error) {
	t, err := ParseTarget(ip)
	if err != nil {
		return nil, err
	}
	kind, err := detectKind(r)
	if err != nil {
		return nil, err
	}
	if err := guardAgainstSelf(r, t, force); err != nil {
		return nil, err
	}
	if err := guardWhitelistConflict(r, t, "block"); err != nil {
		return nil, err
	}

	res := &Result{Message: fmt.Sprintf("已封禁 %s（%s）", t.String(), kind)}
	switch kind {
	case FirewallFirewalld:
		rule := firewalldBlockRule(t.CIDR)
		if _, err := run(r, "sudo -n firewall-cmd --permanent --add-rich-rule="+shellQuote(rule)+" 2>&1"); err != nil {
			return nil, fmt.Errorf("firewalld 添加封禁规则失败: %w", err)
		}
		if _, err := run(r, "sudo -n firewall-cmd --reload 2>&1"); err != nil {
			_, _ = run(r, "sudo -n firewall-cmd --permanent --remove-rich-rule="+shellQuote(rule))
			return nil, fmt.Errorf("firewalld reload 失败，已撤销规则: %w", err)
		}
		res.AddStep("已添加 firewalld rich rule（永久生效）")
	case FirewallUFW:
		if _, err := run(r, "LC_ALL=C sudo -n ufw insert 1 deny from "+shellQuote(t.CIDR)+" comment "+shellQuote(commentBlock)+" 2>&1"); err != nil {
			// 旧版 ufw 不支持 comment 参数时降级。
			if _, err2 := run(r, "LC_ALL=C sudo -n ufw insert 1 deny from "+shellQuote(t.CIDR)+" 2>&1"); err2 != nil {
				return nil, fmt.Errorf("ufw 添加封禁规则失败: %w", err)
			}
			res.AddWarning("当前 ufw 版本不支持规则注释，封禁已生效但列表可能无法识别来源")
		}
		res.AddStep("已在 ufw 顶部插入 deny 规则")
	case FirewallIPTables:
		if err := iptablesAdd(r, t, "block"); err != nil {
			return nil, err
		}
		res.AddStep("已向 INPUT 链插入 DROP 规则")
	}

	st, err := ListFirewallRules(r)
	if err == nil {
		found := false
		for _, rule := range st.Blocked {
			if rule.Target == t.String() || rule.Target == t.CIDR {
				found = true
			}
		}
		if found {
			res.AddStep("已确认规则出现在封禁列表中")
		} else {
			res.AddWarning("规则已执行，但未在列表中检索到，请手动确认")
		}
	}

	persist, warnings := persistFirewall(r, kind)
	res.AddStep("持久化: %s", persist)
	for _, w := range warnings {
		res.AddWarning("%s", w)
	}
	return res, nil
}

// UnblockIP 解除对 IP 或网段的封禁。
func UnblockIP(r Runner, ip string) (*Result, error) {
	t, err := ParseTarget(ip)
	if err != nil {
		return nil, err
	}
	kind, err := detectKind(r)
	if err != nil {
		return nil, err
	}
	res := &Result{Message: fmt.Sprintf("已解除对 %s 的封禁（%s）", t.String(), kind)}
	switch kind {
	case FirewallFirewalld:
		rule := firewalldBlockRule(t.CIDR)
		if _, err := run(r, "sudo -n firewall-cmd --permanent --remove-rich-rule="+shellQuote(rule)+" 2>&1"); err != nil {
			return nil, fmt.Errorf("firewalld 移除封禁规则失败: %w", err)
		}
		if _, err := run(r, "sudo -n firewall-cmd --reload 2>&1"); err != nil {
			return nil, fmt.Errorf("firewalld reload 失败: %w", err)
		}
		res.AddStep("已移除 firewalld rich rule")
	case FirewallUFW:
		if _, err := run(r, "LC_ALL=C sudo -n ufw --force delete deny from "+shellQuote(t.CIDR)+" 2>&1"); err != nil {
			return nil, fmt.Errorf("ufw 删除封禁规则失败: %w", err)
		}
		res.AddStep("已删除 ufw deny 规则")
	case FirewallIPTables:
		if err := iptablesDelete(r, t, "block"); err != nil {
			return nil, err
		}
		res.AddStep("已从 INPUT 链删除 DROP 规则")
	}
	persist, warnings := persistFirewall(r, kind)
	res.AddStep("持久化: %s", persist)
	for _, w := range warnings {
		res.AddWarning("%s", w)
	}
	return res, nil
}

// AllowIP 将 IP 或网段加入白名单（放行）。
func AllowIP(r Runner, ip string) (*Result, error) {
	t, err := ParseTarget(ip)
	if err != nil {
		return nil, err
	}
	kind, err := detectKind(r)
	if err != nil {
		return nil, err
	}
	if err := guardWhitelistConflict(r, t, "allow"); err != nil {
		return nil, err
	}
	res := &Result{Message: fmt.Sprintf("已放行 %s（%s）", t.String(), kind)}
	switch kind {
	case FirewallFirewalld:
		// 使用 trusted 区域，能绕过默认 zone 的 drop 规则。
		if _, err := run(r, "sudo -n firewall-cmd --permanent --zone=trusted --add-source="+shellQuote(t.CIDR)+" 2>&1"); err != nil {
			return nil, fmt.Errorf("firewalld 添加白名单失败: %w", err)
		}
		if _, err := run(r, "sudo -n firewall-cmd --reload 2>&1"); err != nil {
			_, _ = run(r, "sudo -n firewall-cmd --permanent --zone=trusted --remove-source="+shellQuote(t.CIDR))
			return nil, fmt.Errorf("firewalld reload 失败，已撤销: %w", err)
		}
		res.AddStep("已将来源加入 firewalld trusted 区域")
	case FirewallUFW:
		if _, err := run(r, "LC_ALL=C sudo -n ufw insert 1 allow from "+shellQuote(t.CIDR)+" comment "+shellQuote(commentAllow)+" 2>&1"); err != nil {
			if _, err2 := run(r, "LC_ALL=C sudo -n ufw insert 1 allow from "+shellQuote(t.CIDR)+" 2>&1"); err2 != nil {
				return nil, fmt.Errorf("ufw 添加放行规则失败: %w", err)
			}
			res.AddWarning("当前 ufw 版本不支持规则注释")
		}
		res.AddStep("已在 ufw 顶部插入 allow 规则")
	case FirewallIPTables:
		if err := iptablesAdd(r, t, "allow"); err != nil {
			return nil, err
		}
		res.AddStep("已向 INPUT 链插入 ACCEPT 规则")
	}
	persist, warnings := persistFirewall(r, kind)
	res.AddStep("持久化: %s", persist)
	for _, w := range warnings {
		res.AddWarning("%s", w)
	}
	return res, nil
}

// DisallowIP 将 IP 或网段移出白名单。
func DisallowIP(r Runner, ip string) (*Result, error) {
	t, err := ParseTarget(ip)
	if err != nil {
		return nil, err
	}
	kind, err := detectKind(r)
	if err != nil {
		return nil, err
	}
	res := &Result{Message: fmt.Sprintf("已取消放行 %s（%s）", t.String(), kind)}
	switch kind {
	case FirewallFirewalld:
		if _, err := run(r, "sudo -n firewall-cmd --permanent --zone=trusted --remove-source="+shellQuote(t.CIDR)+" 2>&1"); err != nil {
			return nil, fmt.Errorf("firewalld 移除白名单失败: %w", err)
		}
		if _, err := run(r, "sudo -n firewall-cmd --reload 2>&1"); err != nil {
			return nil, fmt.Errorf("firewalld reload 失败: %w", err)
		}
	case FirewallUFW:
		if _, err := run(r, "LC_ALL=C sudo -n ufw --force delete allow from "+shellQuote(t.CIDR)+" 2>&1"); err != nil {
			return nil, fmt.Errorf("ufw 删除放行规则失败: %w", err)
		}
	case FirewallIPTables:
		if err := iptablesDelete(r, t, "allow"); err != nil {
			return nil, err
		}
	}
	persist, warnings := persistFirewall(r, kind)
	res.AddStep("持久化: %s", persist)
	for _, w := range warnings {
		res.AddWarning("%s", w)
	}
	return res, nil
}

// --- iptables 具体操作 ---

func iptablesAdd(r Runner, t Target, action string) error {
	comment := commentBlock
	target := "DROP"
	if action == "allow" {
		comment = commentAllow
		target = "ACCEPT"
	}
	bins := []string{"iptables"}
	v6 := strings.Contains(t.CIDR, ":")
	if v6 {
		if !ip6tablesAvailable(r) {
			return errors.New("目标为 IPv6，但远端没有可用的 ip6tables")
		}
		bins = []string{"ip6tables"}
	}
	for _, bin := range bins {
		cmd := fmt.Sprintf("sudo -n %s -w 5 -I INPUT 1 -s %s -m comment --comment %s -j %s",
			bin, shellQuote(t.CIDR), shellQuote(comment), target)
		if _, err := run(r, cmd); err != nil {
			return fmt.Errorf("%s 添加规则失败: %w", bin, err)
		}
	}
	return nil
}

func iptablesDelete(r Runner, t Target, action string) error {
	comment := commentBlock
	if action == "allow" {
		comment = commentAllow
	}
	bins := []string{"iptables"}
	if strings.Contains(t.CIDR, ":") {
		bins = []string{"ip6tables"}
		if !ip6tablesAvailable(r) {
			return errors.New("目标为 IPv6，但远端没有可用的 ip6tables")
		}
	}
	for _, bin := range bins {
		rules, err := iptablesInputRules(r, bin == "ip6tables")
		if err != nil {
			return err
		}
		// 从后往前按序号删除，避免序号位移。
		var toDelete []int
		for _, rule := range rules {
			if strings.Contains(rule.Line, comment) && strings.Contains(rule.Line, t.CIDR) {
				toDelete = append(toDelete, rule.Index)
			}
		}
		sort.Sort(sort.Reverse(sort.IntSlice(toDelete)))
		for _, idx := range toDelete {
			if _, err := run(r, fmt.Sprintf("sudo -n %s -w 5 -D INPUT %d", bin, idx)); err != nil {
				return fmt.Errorf("%s 删除第 %d 条规则失败: %w", bin, idx, err)
			}
		}
	}
	return nil
}

// --- 持久化 ---

func persistFirewall(r Runner, kind FirewallKind) (string, []string) {
	var warnings []string
	switch kind {
	case FirewallFirewalld:
		return "firewalld --permanent 已写入磁盘", nil
	case FirewallUFW:
		return "ufw 规则已写入 /etc/ufw", nil
	case FirewallIPTables:
		if commandExists(r, "netfilter-persistent") {
			if _, err := run(r, "sudo -n netfilter-persistent save 2>&1"); err != nil {
				warnings = append(warnings, "netfilter-persistent save 失败，规则重启后可能丢失: "+err.Error())
			}
			return "netfilter-persistent save", warnings
		}
		if ok, _ := remoteFileExists(r, "/etc/iptables"); ok {
			script := "iptables-save > /etc/iptables/rules.v4"
			if ip6tablesAvailable(r) {
				script += "; ip6tables-save > /etc/iptables/rules.v6"
			}
			if _, err := run(r, sudoSh(script)); err != nil {
				warnings = append(warnings, "保存到 /etc/iptables 失败，规则重启后可能丢失: "+err.Error())
			}
			return "/etc/iptables/rules.v4", warnings
		}
		if commandExists(r, "iptables-save") {
			warnings = append(warnings, "未找到 netfilter-persistent 或 /etc/iptables，当前规则不会在重启后保留；可安装 iptables-persistent 后重试")
			return "未持久化（仅当前运行期生效）", warnings
		}
		warnings = append(warnings, "远端缺少 iptables-save，规则无法持久化")
		return "未持久化", warnings
	default:
		return "无需持久化", nil
	}
}

// OpenFirewallPort 尽量在当前生效的防火墙上放行 TCP 端口（用于 SSH 端口变更）。
// 失败时返回错误，由调用方决定是否继续；不会隐式安装防火墙。
func OpenFirewallPort(r Runner, port int) (*Result, error) {
	if err := ValidatePort(port); err != nil {
		return nil, err
	}
	st, err := DetectFirewall(r)
	if err != nil {
		return nil, err
	}
	if !st.Active {
		return nil, errors.New("未检测到正在运行的防火墙")
	}
	res := &Result{Message: fmt.Sprintf("已在 %s 放行 TCP %d", st.Kind, port)}

	switch st.Kind {
	case FirewallFirewalld:
		portSpec := fmt.Sprintf("%d/tcp", port)
		cmd := fmt.Sprintf("sh -c 'firewall-cmd --add-port=%s && firewall-cmd --permanent --add-port=%s'", portSpec, portSpec)
		if _, err := run(r, sudoSh(cmd)); err != nil {
			return nil, fmt.Errorf("firewalld 放行端口失败: %w", err)
		}
		res.AddStep("firewall-cmd 已放行 %s（运行期 + 永久）", portSpec)

	case FirewallUFW:
		rule := fmt.Sprintf("%d/tcp", port)
		if _, err := run(r, "sudo -n ufw allow "+rule+" 2>&1"); err != nil {
			return nil, fmt.Errorf("ufw 放行端口失败: %w", err)
		}
		res.AddStep("ufw 已放行 %s", rule)

	case FirewallIPTables:
		rule := fmt.Sprintf("-p tcp --dport %d -j ACCEPT", port)
		cmd := fmt.Sprintf("sh -c 'iptables -w 5 -C INPUT %s 2>/dev/null || iptables -w 5 -I INPUT 1 %s'", rule, rule)
		if _, err := run(r, sudoSh(cmd)); err != nil {
			return nil, fmt.Errorf("iptables 放行端口失败: %w", err)
		}
		res.AddStep("iptables 已在 INPUT 链首部插入放行规则")
		msg, warns := persistFirewall(r, FirewallIPTables)
		res.AddWarning("iptables 放行规则持久化：%s", msg)
		for _, w := range warns {
			res.AddWarning("%s", w)
		}

	default:
		return nil, fmt.Errorf("未检测到受支持的防火墙（firewalld/ufw/iptables）")
	}
	return res, nil
}
