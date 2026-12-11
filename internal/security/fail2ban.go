package security

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	fail2banPersistFile = "/etc/fail2ban/jail.d/guardshell.local"
	fail2banClientBin   = "fail2ban-client"
)

var fail2banParams = []string{"maxretry", "bantime", "findtime"}

// JailStatus 描述单个 fail2ban jail 的运行状态。
type JailStatus struct {
	Jail            string
	CurrentlyFailed int
	TotalFailed     int
	CurrentlyBanned int
	TotalBanned     int
	BannedIPs       []string
	Params          map[string]string
}

// Fail2banStatus 是 fail2ban 总体状态。
type Fail2banStatus struct {
	Installed   bool
	Running     bool
	Version     string
	ServiceUnit string
	Jails       []JailStatus
	Whitelist   []string
	WhitelistIn string
	Warnings    []string
}

func fail2banAvailable(r Runner) bool {
	return commandExists(r, fail2banClientBin)
}

// Fail2banVersion 返回 fail2ban 版本号。
func Fail2banVersion(r Runner) string {
	if !fail2banAvailable(r) {
		return ""
	}
	out, err := run(r, fail2banClientBin+" --version 2>&1")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.SplitN(out, "\n", 2)[0])
}

func fail2banRunning(r Runner) bool {
	if systemdPresent(r) {
		if activeUnitNoSudo(r, "fail2ban.service") {
			return true
		}
	}
	if commandExists(r, "service") {
		if _, err := run(r, "sudo -n service fail2ban status >/dev/null 2>&1"); err == nil {
			return true
		}
	}
	out, err := run(r, "sudo -n "+fail2banClientBin+" ping 2>&1")
	return err == nil && strings.Contains(strings.ToLower(out), "pong")
}

// listJails 返回当前启用的 jail 名称。
func listJails(r Runner) ([]string, error) {
	out, err := run(r, "sudo -n "+fail2banClientBin+" status 2>&1")
	if err != nil {
		return nil, fmt.Errorf("读取 fail2ban 状态失败: %w", err)
	}
	lower := strings.ToLower(out)
	idx := strings.Index(lower, "jail list:")
	if idx < 0 {
		return nil, nil
	}
	rest := out[idx+len("jail list:"):]
	// Jail 列表在行尾，可能带制表符或换行。
	line := strings.SplitN(rest, "\n", 2)[0]
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, nil
	}
	parts := strings.Split(line, ",")
	jails := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" && ValidateJail(p) == nil {
			jails = append(jails, p)
		}
	}
	sort.Strings(jails)
	return jails, nil
}

// parseJailStatus 解析 fail2ban-client status <jail> 的树形输出。
func parseJailStatus(jail, raw string) JailStatus {
	st := JailStatus{Jail: jail, Params: map[string]string{}}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// 去掉 |- `- 等树形字符
		line = strings.TrimLeft(line, "|`- \t")
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])
		switch key {
		case "currently failed":
			st.CurrentlyFailed, _ = strconv.Atoi(strings.Fields(val + " 0")[0])
		case "total failed":
			st.TotalFailed, _ = strconv.Atoi(strings.Fields(val + " 0")[0])
		case "currently banned":
			st.CurrentlyBanned, _ = strconv.Atoi(strings.Fields(val + " 0")[0])
		case "total banned":
			st.TotalBanned, _ = strconv.Atoi(strings.Fields(val + " 0")[0])
		case "banned ip list":
			for _, ip := range strings.Fields(val) {
				if ip != "" {
					st.BannedIPs = append(st.BannedIPs, ip)
				}
			}
		}
	}
	sort.Strings(st.BannedIPs)
	return st
}

func jailParams(r Runner, jail string) map[string]string {
	params := map[string]string{}
	for _, p := range fail2banParams {
		out, err := run(r, "sudo -n "+fail2banClientBin+" get "+jail+" "+p+" 2>/dev/null")
		if err != nil {
			continue
		}
		if v := lastToken(out); v != "" {
			params[p] = v
		}
	}
	return params
}

func lastToken(s string) string {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}

// DockerJailsHint 提示容器环境里 fail2ban 可能看不到宿主机日志。
const DockerJailsHint = "若远端为容器环境，fail2ban 需要额外配置 logpath / backend，否则看不到 sshd 日志"

// dockerPresent 判断远端是否运行 Docker（宿主或容器内）。
func dockerPresent(r Runner) bool {
	_, err := run(r, "test -f /.dockerenv || command -v docker >/dev/null 2>&1")
	return err == nil
}

// ReportFail2ban 汇总 fail2ban 状态。未安装时返回 Installed=false 而不是错误。
func ReportFail2ban(r Runner) (Fail2banStatus, error) {
	st := Fail2banStatus{}
	if !fail2banAvailable(r) {
		return st, nil
	}
	st.Installed = true
	st.Version = Fail2banVersion(r)
	st.Running = fail2banRunning(r)
	if systemdPresent(r) && activeUnitNoSudo(r, "fail2ban.service") {
		st.ServiceUnit = "fail2ban.service"
	}
	if !st.Running {
		return st, nil
	}

	jails, err := listJails(r)
	if err != nil {
		return st, err
	}
	for _, jail := range jails {
		out, err := run(r, "sudo -n "+fail2banClientBin+" status "+jail+" 2>&1")
		if err != nil {
			continue
		}
		js := parseJailStatus(jail, out)
		js.Params = jailParams(r, jail)
		st.Jails = append(st.Jails, js)
	}

	st.Whitelist, st.WhitelistIn = readWhitelist(r)
	if len(st.Jails) == 0 {
		st.Warnings = append(st.Warnings, "没有发现启用的 jail；请检查 /etc/fail2ban/jail.local 或 jail.d 配置")
	}
	if dockerPresent(r) {
		st.Warnings = append(st.Warnings, "检测到 Docker：容器端口由 DOCKER-USER 链转发，fail2ban 的 iptables 动作可能不生效，建议改用 firewalld 或 nftables 方案")
	}
	return st, nil
}

// --- 封禁 / 解封 ---

func checkJailRunning(r Runner, jail string) error {
	if err := ValidateJail(jail); err != nil {
		return err
	}
	if !fail2banAvailable(r) {
		return errors.New("远端未安装 fail2ban（未找到 fail2ban-client）")
	}
	if !fail2banRunning(r) {
		return errors.New("fail2ban 服务未运行，请先启动 fail2ban")
	}
	return nil
}

// BanIP 手动封禁 IP。fail2ban 的封禁是运行态操作，会写入 fail2ban 数据库并持久于 bantime 时间内。
func BanIP(r Runner, jail, ip string, force bool) (*Result, error) {
	if err := checkJailRunning(r, jail); err != nil {
		return nil, err
	}
	target, err := ParseTarget(ip)
	if err != nil {
		return nil, err
	}
	if target.Range {
		return nil, errors.New("不能在 fail2ban 中封禁整个网段，请封禁单个 IP")
	}
	if isLoopback(target.Host) && !force {
		return nil, fmt.Errorf("拒绝封禁回环地址 %s（如确需继续请勾选强制）", target.Host)
	}

	res := &Result{Message: fmt.Sprintf("已在 %s 中封禁 %s", jail, target.Host)}
	_, err = run(r, "sudo -n "+fail2banClientBin+" set "+jail+" banip "+shellQuote(target.Host)+" 2>&1")
	if err != nil {
		return nil, fmt.Errorf("封禁 %s 失败: %w", target.Host, err)
	}
	// 校验是否生效
	if out, err := run(r, "sudo -n "+fail2banClientBin+" status "+jail); err == nil {
		js := parseJailStatus(jail, out)
		found := false
		for _, b := range js.BannedIPs {
			if b == target.Host {
				found = true
			}
		}
		if !found {
			res.AddWarning("命令已执行，但在封禁列表中未找到该 IP，请手动确认")
		} else {
			res.AddStep("已确认 %s 出现在 %s 的封禁列表中", target.Host, jail)
		}
	}
	return res, nil
}

// UnbanIP 解封 IP。
func UnbanIP(r Runner, jail, ip string) (*Result, error) {
	if err := checkJailRunning(r, jail); err != nil {
		return nil, err
	}
	target, err := ParseTarget(ip)
	if err != nil {
		return nil, err
	}
	if target.Range {
		return nil, errors.New("请填写单个 IP，而不是网段")
	}
	res := &Result{Message: fmt.Sprintf("已在 %s 中解封 %s", jail, target.Host)}
	if _, err := run(r, "sudo -n "+fail2banClientBin+" set "+jail+" unbanip "+shellQuote(target.Host)+" 2>&1"); err != nil {
		return nil, fmt.Errorf("解封 %s 失败: %w", target.Host, err)
	}
	res.AddStep("已执行 unbanip")
	return res, nil
}

// UnbanAll 解封某个 jail 的全部 IP。
func UnbanAll(r Runner, jail string) (*Result, error) {
	if err := checkJailRunning(r, jail); err != nil {
		return nil, err
	}
	out, err := run(r, "sudo -n "+fail2banClientBin+" status "+jail)
	if err != nil {
		return nil, err
	}
	js := parseJailStatus(jail, out)
	res := &Result{Message: fmt.Sprintf("已解封 %s 中的 %d 个 IP", jail, len(js.BannedIPs))}
	for _, ip := range js.BannedIPs {
		if _, err := run(r, "sudo -n "+fail2banClientBin+" set "+jail+" unbanip "+shellQuote(ip)); err != nil {
			res.AddWarning("解封 %s 失败: %v", ip, err)
		}
	}
	return res, nil
}

// --- 参数调整与持久化 ---

// SetFail2banParam 修改 jail 参数并写入持久化文件。
// 先写持久化配置再 reload，避免“运行态已改、重启后丢失”的中间状态。
func SetFail2banParam(r Runner, jail, param, value string) (*Result, error) {
	if err := checkJailRunning(r, jail); err != nil {
		return nil, err
	}
	param = strings.TrimSpace(param)
	value = strings.TrimSpace(value)
	if err := ValidateFail2banValue(param, value); err != nil {
		return nil, err
	}

	res := &Result{Message: fmt.Sprintf("已将 %s 的 %s 设置为 %s", jail, param, value)}

	oldContent, exists, err := readFile(r, fail2banPersistFile)
	if err != nil {
		return nil, err
	}
	backup := ""
	if exists {
		backup, err = backupFile(r, fail2banPersistFile)
		if err != nil {
			return nil, fmt.Errorf("写入前备份失败，已中止: %w", err)
		}
		res.Backup = backup
		res.AddStep("已备份 %s 到 %s", fail2banPersistFile, backup)
	}

	newContent := mergeINISection(oldContent, jail, map[string]string{param: value})
	if err := writeFileRoot(r, fail2banPersistFile, newContent); err != nil {
		return nil, err
	}
	res.AddStep("已写入持久化配置 %s", fail2banPersistFile)

	if _, err := run(r, "sudo -n "+fail2banClientBin+" reload "+jail+" 2>&1"); err != nil {
		// reload 失败则整体回滚。
		if exists {
			_ = restoreFile(r, backup, fail2banPersistFile)
		} else {
			_ = removeFileRoot(r, fail2banPersistFile)
		}
		_, _ = run(r, "sudo -n "+fail2banClientBin+" reload 2>&1")
		return nil, fmt.Errorf("重载 fail2ban 配置失败，已回滚: %w", err)
	}
	res.AddStep("fail2ban 已重载 %s", jail)

	if got := jailParams(r, jail)[param]; got != "" {
		if got != value {
			res.AddWarning("当前运行值为 %s，与写入值 %s 不一致（可能被其他配置覆盖）", got, value)
		} else {
			res.AddStep("已确认运行值: %s = %s", param, got)
		}
	}
	return res, nil
}

// --- 白名单 ---

func isLoopback(ip string) bool {
	return ip == "127.0.0.1" || ip == "::1"
}

// readWhitelist 读取 ignoreip 白名单。优先读 GuardShell 持久化文件，其次汇总各 jail。
func readWhitelist(r Runner) ([]string, string) {
	if content, exists, err := readFile(r, fail2banPersistFile); err == nil && exists {
		if v, ok := iniGet(content, "DEFAULT", "ignoreip"); ok {
			list := parseIPList(v)
			return list, fail2banPersistFile
		}
	}
	// 汇总所有 jail 的白名单。
	seen := map[string]bool{}
	var list []string
	if jails, err := listJails(r); err == nil {
		for _, jail := range jails {
			out, err := run(r, "sudo -n "+fail2banClientBin+" get "+jail+" ignoreip 2>/dev/null")
			if err != nil {
				continue
			}
			for _, ip := range parseIPList(out) {
				if !seen[ip] {
					seen[ip] = true
					list = append(list, ip)
				}
			}
		}
	}
	sort.Strings(list)
	return list, "各 jail 的 ignoreip 汇总"
}

func parseIPList(s string) []string {
	s = strings.ReplaceAll(s, ",", " ")
	var out []string
	for _, f := range strings.Fields(s) {
		if f != "" {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// AddWhitelist 将 IP/网段加入 fail2ban 的 ignoreip 白名单。
func AddWhitelist(r Runner, ip string) (*Result, error) {
	if !fail2banAvailable(r) {
		return nil, errors.New("远端未安装 fail2ban（未找到 fail2ban-client）")
	}
	target, err := ParseTarget(ip)
	if err != nil {
		return nil, err
	}
	entry := target.String()
	list, _ := readWhitelist(r)
	for _, e := range list {
		if e == entry {
			return &Result{Message: fmt.Sprintf("%s 已在白名单中", entry)}, nil
		}
	}
	list = append(list, entry)
	sort.Strings(list)
	return writeWhitelist(r, list, fmt.Sprintf("已将 %s 加入 fail2ban 白名单", entry))
}

// RemoveWhitelist 从白名单移除 IP/网段。
func RemoveWhitelist(r Runner, ip string) (*Result, error) {
	if !fail2banAvailable(r) {
		return nil, errors.New("远端未安装 fail2ban（未找到 fail2ban-client）")
	}
	target, err := ParseTarget(ip)
	if err != nil {
		return nil, err
	}
	entry := target.String()
	list, _ := readWhitelist(r)
	kept := make([]string, 0, len(list))
	for _, e := range list {
		if e != entry {
			kept = append(kept, e)
		}
	}
	if len(kept) == len(list) {
		return &Result{Message: fmt.Sprintf("%s 不在白名单中", entry)}, nil
	}
	if len(kept) == 0 {
		return nil, errors.New("白名单不能为空，请至少保留一个地址")
	}
	return writeWhitelist(r, kept, fmt.Sprintf("已将 %s 从 fail2ban 白名单移除", entry))
}

func writeWhitelist(r Runner, list []string, msg string) (*Result, error) {
	res := &Result{Message: msg}
	oldContent, exists, err := readFile(r, fail2banPersistFile)
	if err != nil {
		return nil, err
	}
	backup := ""
	if exists {
		backup, err = backupFile(r, fail2banPersistFile)
		if err != nil {
			return nil, err
		}
		res.Backup = backup
	}
	value := strings.Join(list, " ")
	newContent := mergeINISection(oldContent, "DEFAULT", map[string]string{"ignoreip": value})
	if err := writeFileRoot(r, fail2banPersistFile, newContent); err != nil {
		return nil, err
	}
	if _, err := run(r, "sudo -n "+fail2banClientBin+" reload 2>&1"); err != nil {
		if exists {
			_ = restoreFile(r, backup, fail2banPersistFile)
		} else {
			_ = removeFileRoot(r, fail2banPersistFile)
		}
		_, _ = run(r, "sudo -n "+fail2banClientBin+" reload 2>&1")
		return nil, fmt.Errorf("重载 fail2ban 配置失败，已回滚: %w", err)
	}
	res.AddStep("已写入 %s 并重载 fail2ban", fail2banPersistFile)
	return res, nil
}

// --- INI 合并（保留注释与其他配置）---

// iniGet 读取 INI 文件中某节的键值。
func iniGet(content, section, key string) (string, bool) {
	cur := ""
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			cur = strings.TrimSpace(t[1 : len(t)-1])
			continue
		}
		if !strings.EqualFold(cur, section) {
			continue
		}
		if idx := strings.Index(t, "="); idx > 0 {
			k := strings.TrimSpace(t[:idx])
			if strings.EqualFold(k, key) {
				return strings.TrimSpace(t[idx+1:]), true
			}
		}
	}
	return "", false
}

// mergeINISection 在 content 的指定节中合并键值，保留注释和其他内容。
// 节不存在时追加到文件末尾。
func mergeINISection(content, section string, kv map[string]string) string {
	if strings.TrimSpace(content) == "" {
		content = "# 由 GuardShell 管理\n"
	}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	cur := ""
	sectionStart := -1
	sectionEnd := len(lines)
	inserted := map[string]bool{}

	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			if sectionStart >= 0 && sectionEnd == len(lines) {
				sectionEnd = i
			}
			cur = strings.TrimSpace(t[1 : len(t)-1])
			if strings.EqualFold(cur, section) {
				sectionStart = i
			}
			continue
		}
		if sectionStart < 0 || !strings.EqualFold(cur, section) {
			continue
		}
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if idx := strings.Index(t, "="); idx > 0 {
			k := strings.TrimSpace(t[:idx])
			for want, val := range kv {
				if strings.EqualFold(k, want) {
					indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
					lines[i] = fmt.Sprintf("%s%s = %s", indent, want, val)
					inserted[want] = true
				}
			}
		}
	}

	if sectionStart < 0 {
		// 追加新节
		var b strings.Builder
		b.WriteString(strings.Join(lines, "\n"))
		if !strings.HasSuffix(b.String(), "\n") {
			b.WriteString("\n")
		}
		b.WriteString("\n[" + section + "]\n")
		keys := sortedKeys(kv)
		for _, k := range keys {
			b.WriteString(fmt.Sprintf("%s = %s\n", k, kv[k]))
		}
		return b.String()
	}

	// 在节内追补缺失的键（放在节末尾，即下一个 section 之前）。
	var missing []string
	for _, k := range sortedKeys(kv) {
		if !inserted[k] {
			missing = append(missing, fmt.Sprintf("%s = %s", k, kv[k]))
		}
	}
	if len(missing) == 0 {
		return strings.Join(lines, "\n")
	}
	// 去掉节尾的空行后再插入，保持整洁。
	end := sectionEnd
	for end > sectionStart+1 && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	out := make([]string, 0, len(lines)+len(missing))
	out = append(out, lines[:end]...)
	out = append(out, missing...)
	out = append(out, lines[end:]...)
	return strings.Join(out, "\n")
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
