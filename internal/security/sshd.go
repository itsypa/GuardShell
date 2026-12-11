package security

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	sshdConfigPath   = "/etc/ssh/sshd_config"
	sshdDropInDir    = "/etc/ssh/sshd_config.d"
	guardshellDropIn = "/etc/ssh/sshd_config.d/00-guardshell.conf"
	sshSocketDropIn  = "/etc/systemd/system/ssh.socket.d/guardshell.conf"
)

// SSHStatus 是 SSH 服务当前状态快照。
type SSHStatus struct {
	DaemonActive           bool
	SocketActive           bool
	Ports                  []int
	Port                   string
	PasswordAuthentication bool
	PubkeyAuthentication   bool
	PermitRootLogin        string
	ConfigPath             string
	Includes               []string
	Activation             string // systemd / systemd-socket / sysv / unknown
	Unit                   string
	EffectiveFrom          string // sshd -T 或配置解析
	Warnings               []string
}

// PasswordEnabled 便于 UI 展示。
func (s SSHStatus) PasswordEnabled() bool { return s.PasswordAuthentication }

// --- 底层探测 ---

// sshdBinary 定位远端 sshd 可执行文件。
func sshdBinary(r Runner) (string, error) {
	for _, p := range []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd", "/usr/bin/sshd"} {
		if ok, err := runBool(r, "test -x "+p); err == nil && ok {
			return p, nil
		}
	}
	if commandExists(r, "sshd") {
		return "sshd", nil
	}
	return "", errors.New("远端未找到 sshd 可执行文件")
}

func systemdPresent(r Runner) bool {
	return commandExists(r, "systemctl")
}

// activeUnit 判断 systemd 单元是否处于 active 状态。
func activeUnit(r Runner, unit string) bool {
	if !systemdPresent(r) {
		return false
	}
	_, err := r.Run("sudo -n systemctl is-active --quiet " + shellQuote(unit))
	return err == nil
}

func activeUnitNoSudo(r Runner, unit string) bool {
	if !systemdPresent(r) {
		return false
	}
	_, err := r.Run("systemctl is-active --quiet " + shellQuote(unit))
	return err == nil
}

// unitListenPorts 通过 systemctl show 读取 socket 单元的监听端口。
func unitListenPorts(r Runner, unit string) []int {
	out, err := run(r, "systemctl show "+shellQuote(unit)+" --property=Listen --value 2>/dev/null")
	if err != nil {
		return nil
	}
	return extractPorts(out)
}

var portToken = regexp.MustCompile(`(?i)(?:^|[^0-9])(?:\[[^\]]*\]:|:[0-9.:]*:|[0-9.]+:)([0-9]{1,5})(?:[^0-9]|$)`)

func extractPorts(s string) []int {
	seen := map[int]bool{}
	var ports []int
	for _, m := range portToken.FindAllStringSubmatch(s, -1) {
		var p int
		if _, err := fmt.Sscanf(m[1], "%d", &p); err == nil && p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	return ports
}

// listeningPorts 读取远端 TCP 监听端口集合。第二个返回值表示探测是否成功。
func listeningPorts(r Runner) (map[int]bool, bool) {
	for _, cmd := range []string{"ss -tlnH", "netstat -tln"} {
		out, err := run(r, sudoSh(cmd))
		if err == nil {
			set := map[int]bool{}
			for _, p := range extractPorts(out) {
				set[p] = true
			}
			return set, true
		}
	}
	return nil, false
}

// ensureSSHDPrivSep 确保 sshd 特权分离目录存在。
// sshd -t/-T 在服务停止后（例如套接字激活模式）会因缺少 /run/sshd 而直接失败。
func ensureSSHDPrivSep(r Runner) {
	_, _ = run(r, sudoSh("mkdir -p /run/sshd && chmod 0755 /run/sshd && chown root:root /run/sshd"))
}

// sshdEffective 执行 sshd -T 获取最终生效配置。
func sshdEffective(r Runner, sshd string) (map[string][]string, string, error) {
	out, err := run(r, sudoSh(sshd+" -T"))
	if err != nil {
		return nil, "", err
	}
	eff := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		eff[key] = append(eff[key], strings.Join(fields[1:], " "))
	}
	return eff, out, nil
}

func effFirst(eff map[string][]string, key string) (string, bool) {
	vals := eff[strings.ToLower(key)]
	if len(vals) == 0 {
		return "", false
	}
	return vals[0], true
}

func effBool(eff map[string][]string, key string) (bool, bool) {
	v, ok := effFirst(eff, key)
	if !ok {
		return false, false
	}
	switch strings.ToLower(v) {
	case "yes", "true":
		return true, true
	case "no", "false":
		return false, true
	}
	return false, false
}

// --- 配置解析 ---

type sshdDirective struct {
	Key     string
	Value   string
	Line    int
	InMatch bool
}

// parseSSHDConfig 解析 sshd_config，只关心 Match 之前的全局指令。
func parseSSHDConfig(text string) []sshdDirective {
	var dirs []sshdDirective
	inMatch := false
	for i, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		key := fields[0]
		if strings.EqualFold(key, "Match") {
			inMatch = true
			continue
		}
		dirs = append(dirs, sshdDirective{
			Key:     key,
			Value:   strings.Join(fields[1:], " "),
			Line:    i,
			InMatch: inMatch,
		})
	}
	return dirs
}

// globalFirst 返回首个全局指令的值（sshd 对多数指令采用“首次出现生效”）。
func globalFirst(dirs []sshdDirective, key string) (string, bool) {
	for _, d := range dirs {
		if !d.InMatch && strings.EqualFold(d.Key, key) {
			return d.Value, true
		}
	}
	return "", false
}

// includeFiles 列出 sshd_config.d 下被通配符包含的文件。
func includeFiles(r Runner) []string {
	out, err := run(r, "sh -c "+shellQuote(`for f in `+sshdDropInDir+`/*.conf; do [ -f "$f" ] && echo "$f"; done`))
	if err != nil || strings.TrimSpace(out) == "" {
		return nil
	}
	var files []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			files = append(files, l)
		}
	}
	return files
}

func configIncludesDropInDir(text string) bool {
	for _, d := range parseSSHDConfig(text) {
		if !d.InMatch && strings.EqualFold(d.Key, "Include") && strings.Contains(d.Value, "sshd_config.d") {
			return true
		}
	}
	return false
}

// --- 状态 ---

// ReportSSH 汇总 SSH 服务状态。优先用 sshd -T 作为生效配置来源。
func ReportSSH(r Runner) (SSHStatus, error) {
	st := SSHStatus{
		ConfigPath:    sshdConfigPath,
		Activation:    "unknown",
		EffectiveFrom: "sshd -T",
	}

	text, exists, err := readFile(r, sshdConfigPath)
	if err != nil {
		return st, err
	}
	if !exists {
		return st, fmt.Errorf("未找到 %s", sshdConfigPath)
	}
	dirs := parseSSHDConfig(text)

	sshd, sshdErr := sshdBinary(r)
	if sshdErr == nil {
		eff, _, err := sshdEffective(r, sshd)
		if err == nil {
			for _, v := range eff["port"] {
				var p int
				if _, e := fmt.Sscanf(strings.TrimSpace(v), "%d", &p); e == nil && p > 0 && p <= 65535 {
					st.Ports = append(st.Ports, p)
				}
			}
			if v, ok := effBool(eff, "passwordauthentication"); ok {
				st.PasswordAuthentication = v
			}
			if v, ok := effBool(eff, "pubkeyauthentication"); ok {
				st.PubkeyAuthentication = v
			}
			if v, ok := effFirst(eff, "permitrootlogin"); ok {
				st.PermitRootLogin = v
			}
		} else {
			st.EffectiveFrom = "配置文件解析"
			st.Warnings = append(st.Warnings, "无法执行 sshd -T（需要免密 sudo），展示值来自配置文件解析，可能被 sshd_config.d 覆盖")
			st.fillFromConfig(dirs)
		}
	} else {
		st.EffectiveFrom = "配置文件解析"
		st.Warnings = append(st.Warnings, sshdErr.Error())
		st.fillFromConfig(dirs)
	}

	if st.Ports == nil {
		if effPorts := configPorts(dirs); len(effPorts) > 0 {
			st.Ports = effPorts
		} else {
			st.Ports = []int{22}
			st.Warnings = append(st.Warnings, "配置中未显式设置 Port，按默认 22 端口展示")
		}
	}
	sort.Ints(st.Ports)
	st.Port = joinPorts(st.Ports)

	st.Includes = includeFiles(r)

	// 服务状态与激活方式。
	st.DaemonActive = activeUnitNoSudo(r, "ssh.service") || activeUnitNoSudo(r, "sshd.service")
	st.SocketActive = activeUnitNoSudo(r, "ssh.socket")
	switch {
	case st.SocketActive && !st.DaemonActive:
		st.Activation = "systemd-socket"
		st.Unit = "ssh.socket"
	case st.DaemonActive && activeUnitNoSudo(r, "ssh.service"):
		st.Activation = "systemd"
		st.Unit = "ssh.service"
	case st.DaemonActive:
		st.Activation = "systemd"
		st.Unit = "sshd.service"
	case systemdPresent(r):
		st.Activation = "systemd"
		if activeUnit(r, "sshd.service") {
			st.Activation = "systemd"
			st.Unit = "sshd.service"
		} else {
			st.Unit = "ssh.service"
		}
	default:
		if commandExists(r, "service") {
			st.Activation = "sysv"
		}
	}

	if st.Activation == "systemd-socket" {
		if p := unitListenPorts(r, "ssh.socket"); len(p) > 0 {
			st.Ports = p
			st.Port = joinPorts(p)
		}
	}

	if st.PasswordAuthentication && st.EffectiveFrom == "配置文件解析" {
		st.Warnings = append(st.Warnings, "密码登录状态未能通过 sshd -T 校验")
	}
	return st, nil
}

func (s *SSHStatus) fillFromConfig(dirs []sshdDirective) {
	if v, ok := globalFirst(dirs, "PasswordAuthentication"); ok {
		s.PasswordAuthentication = strings.EqualFold(v, "yes")
	} else {
		s.PasswordAuthentication = true // sshd 默认 yes
	}
	if v, ok := globalFirst(dirs, "PubkeyAuthentication"); ok {
		s.PubkeyAuthentication = strings.EqualFold(v, "yes")
	} else {
		s.PubkeyAuthentication = true
	}
	if v, ok := globalFirst(dirs, "PermitRootLogin"); ok {
		s.PermitRootLogin = v
	} else {
		s.PermitRootLogin = "prohibit-password"
	}
}

func configPorts(dirs []sshdDirective) []int {
	seen := map[int]bool{}
	var ports []int
	for _, d := range dirs {
		if d.InMatch || !strings.EqualFold(d.Key, "Port") {
			continue
		}
		var p int
		if _, err := fmt.Sscanf(strings.TrimSpace(d.Value), "%d", &p); err == nil && p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	sort.Ints(ports)
	return ports
}

func joinPorts(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, fmt.Sprintf("%d", p))
	}
	return strings.Join(parts, ", ")
}

// --- 配置改写 ---

// applyPortToConfig 将首个全局 Port 改为新端口，并注释后续重复项。
// 返回是否修改成功。
func applyPortToConfig(text string, port int) (string, bool) {
	lines := strings.Split(text, "\n")
	inMatch := false
	replaced := false
	matchLine := -1
	out := make([]string, 0, len(lines)+1)

	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		lower := strings.ToLower(trimmed)
		if matchLine < 0 && strings.HasPrefix(lower, "match ") {
			matchLine = len(out)
		}
		if strings.HasPrefix(lower, "match ") {
			inMatch = true
		}
		fields := strings.Fields(trimmed)
		if !inMatch && len(fields) > 0 && strings.EqualFold(fields[0], "Port") {
			if !replaced {
				indent := raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
				out = append(out, fmt.Sprintf("%sPort %d", indent, port))
				replaced = true
			} else {
				out = append(out, "# GuardShell: 已注释重复的 Port 指令 -> "+trimmed)
			}
			continue
		}
		out = append(out, raw)
	}

	if !replaced {
		insert := "Port " + fmt.Sprint(port)
		if matchLine >= 0 {
			out = append(out[:matchLine], append([]string{insert, ""}, out[matchLine:]...)...)
		} else {
			// 追加到文件末尾，避免破坏开头的注释头。
			if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
				out[len(out)-1] = insert
				out = append(out, "")
			} else {
				out = append(out, insert, "")
			}
		}
	}
	return strings.Join(out, "\n"), true
}

// applyDirectiveToConfig 改写首个全局指令，并注释后续重复项；不存在时插入到首个 Match 之前。
func applyDirectiveToConfig(text, key, value string) string {
	lines := strings.Split(text, "\n")
	inMatch := false
	replaced := false
	matchLine := -1
	out := make([]string, 0, len(lines)+1)

	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		lower := strings.ToLower(trimmed)
		if matchLine < 0 && strings.HasPrefix(lower, "match ") {
			matchLine = len(out)
		}
		if strings.HasPrefix(lower, "match ") {
			inMatch = true
		}
		fields := strings.Fields(trimmed)
		if !inMatch && len(fields) > 0 && strings.EqualFold(fields[0], key) {
			if !replaced {
				indent := raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
				out = append(out, fmt.Sprintf("%s%s %s", indent, key, value))
				replaced = true
			} else {
				out = append(out, fmt.Sprintf("# GuardShell: 重复的 %s 已注释 -> %s", key, trimmed))
			}
			continue
		}
		out = append(out, raw)
	}

	if !replaced {
		insert := fmt.Sprintf("%s %s", key, value)
		if matchLine >= 0 {
			out = append(out[:matchLine], append([]string{insert}, out[matchLine:]...)...)
		} else {
			out = append(out, insert)
		}
	}
	return strings.Join(out, "\n")
}

// --- 服务控制 ---

func serviceCandidates(r Runner) []string {
	if systemdPresent(r) {
		if activeUnitNoSudo(r, "ssh.service") || activeUnit(r, "ssh.service") {
			return []string{"ssh.service", "sshd.service"}
		}
		if activeUnitNoSudo(r, "sshd.service") || activeUnit(r, "sshd.service") {
			return []string{"sshd.service", "ssh.service"}
		}
		return []string{"ssh.service", "sshd.service"}
	}
	return nil
}

// restartSSHDService 依次尝试 sshd / ssh，兼容不同发行版的单元名。
func restartSSHDService(r Runner) (string, error) {
	// systemd 套接字激活（Ubuntu 24.04 等默认）：ssh.service 由 ssh.socket 拉起，
	// 手工 restart ssh.service 不会重新获得监听 FD，会与 socket 抢端口。
	// 正确做法是停止服务、重启 socket，由下一次连接重新激活并读取最新配置。
	if systemdPresent(r) && activeUnitNoSudo(r, "ssh.socket") {
		_, _ = run(r, sudoSh("systemctl stop ssh.service"))
		if _, err := run(r, sudoSh("systemctl restart ssh.socket")); err != nil {
			return "ssh.socket", err
		}
		return "ssh.socket", nil
	}
	var lastErr error
	if systemdPresent(r) {
		for _, unit := range serviceCandidates(r) {
			if _, err := run(r, sudoSh("systemctl restart "+unit)); err == nil {
				return unit, nil
			} else {
				lastErr = err
			}
		}
	}
	for _, name := range []string{"ssh", "sshd"} {
		if commandExists(r, "service") {
			if _, err := run(r, sudoSh("service "+name+" restart")); err == nil {
				return name, nil
			} else {
				lastErr = err
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("未找到可用的 sshd 服务管理方式（systemd / service）")
	}
	return "", lastErr
}

func reloadSSHDService(r Runner) (string, error) {
	if systemdPresent(r) {
		for _, unit := range serviceCandidates(r) {
			if _, err := run(r, sudoSh("systemctl reload "+unit)); err == nil {
				return unit, nil
			}
		}
	}
	return restartSSHDService(r)
}

// RestartSSHD 重启 SSH 服务并校验进程状态。
func RestartSSHD(r Runner) (*Result, error) {
	res := &Result{Message: "SSH 服务已重启"}
	unit, err := restartSSHDService(r)
	if err != nil {
		return nil, fmt.Errorf("重启 SSH 服务失败: %w", err)
	}
	time.Sleep(300 * time.Millisecond)
	if unit != "" {
		res.AddStep("已重启服务单元 %s", unit)
	}
	if !activeUnitNoSudo(r, "ssh.service") && !activeUnitNoSudo(r, "sshd.service") && unit != "" {
		res.AddWarning("服务重启后未检测到 active 状态，请检查 systemctl status %s", unit)
	}
	return res, nil
}

// --- 端口变更 ---

// ChangeSSHPort 修改 SSH 端口，包含备份、语法校验、重启与失败回滚。
// 兼容 Ubuntu 24.04 的 ssh.socket 套接字激活模式。
func ChangeSSHPort(r Runner, port int) (*Result, error) {
	if err := ValidatePort(port); err != nil {
		return nil, err
	}
	ensureSSHDPrivSep(r)
	res := &Result{Message: fmt.Sprintf("SSH 端口已切换为 %d", port)}

	text, exists, err := readFile(r, sshdConfigPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("未找到 %s", sshdConfigPath)
	}
	sshd, err := sshdBinary(r)
	if err != nil {
		return nil, err
	}

	// 端口冲突检测：与当前 SSH 端口相同时按幂等处理；被其他进程监听则直接拒绝。
	if eff, _, e := sshdEffective(r, sshd); e == nil {
		for _, v := range eff["port"] {
			if strings.TrimSpace(v) == fmt.Sprint(port) {
				return &Result{Message: fmt.Sprintf("SSH 端口已经是 %d，无需修改", port)}, nil
			}
		}
	}
	if ports, known := listeningPorts(r); known && ports[port] {
		return nil, fmt.Errorf("端口 %d 已被占用（ss/netstat 检测到监听），请换一个端口", port)
	}

	backup, err := backupFile(r, sshdConfigPath)
	if err != nil {
		return nil, fmt.Errorf("修改端口前备份失败，已中止: %w", err)
	}
	res.Backup = backup
	res.AddStep("已备份配置到 %s", backup)

	newText, _ := applyPortToConfig(text, port)
	if err := writeFileRoot(r, sshdConfigPath, newText); err != nil {
		return nil, err
	}
	res.AddStep("已写入 Port %d", port)

	if out, err := run(r, sudoSh(sshd+" -t")); err != nil {
		_ = restoreFile(r, backup, sshdConfigPath)
		return nil, fmt.Errorf("sshd 配置语法校验失败，已自动回滚: %v; 输出: %s", err, out)
	}
	res.AddStep("sshd -t 语法校验通过")

	// 尽力自动在现有防火墙上放行新端口，避免重启后把自己挡在门外。
	if fw, ferr := OpenFirewallPort(r, port); ferr != nil {
		res.AddWarning("未能自动在防火墙放行 %d/tcp：%v；若远端启用了防火墙，请先手动放行再断开当前会话", port, ferr)
	} else if fw != nil {
		res.AddStep("%s", fw.Message)
		for _, step := range fw.Steps {
			res.AddStep("%s", step)
		}
		for _, w := range fw.Warnings {
			res.AddWarning("%s", w)
		}
	}

	// 检查是否还有其他 Port 来源（Include 文件）。
	for _, d := range parseSSHDConfig(text) {
		if strings.EqualFold(d.Key, "Include") && !d.InMatch {
			res.AddWarning("检测到 Include 指令（%s），请确认其中没有额外的 Port 覆盖", d.Value)
		}
	}

	socketMode := activeUnitNoSudo(r, "ssh.socket")
	if socketMode {
		res.AddStep("检测到 ssh.socket 套接字激活模式，写入 socket 监听覆盖配置")
		dropIn := fmt.Sprintf("[Socket]\nListenStream=\nListenStream=%d\n", port)
		if _, err := run(r, sudoSh("mkdir -p /etc/systemd/system/ssh.socket.d")); err != nil {
			_ = restoreFile(r, backup, sshdConfigPath)
			return nil, fmt.Errorf("创建 ssh.socket 覆盖目录失败: %w", err)
		}
		if err := writeFileRoot(r, sshSocketDropIn, dropIn); err != nil {
			_ = restoreFile(r, backup, sshdConfigPath)
			return nil, err
		}
		if _, err := run(r, sudoSh("systemctl daemon-reload")); err != nil {
			_ = removeFileRoot(r, sshSocketDropIn)
			_ = restoreFile(r, backup, sshdConfigPath)
			return nil, fmt.Errorf("systemctl daemon-reload 失败: %w", err)
		}
		if _, err := restartSSHDService(r); err != nil {
			_ = removeFileRoot(r, sshSocketDropIn)
			_, _ = run(r, sudoSh("systemctl daemon-reload"))
			_, _ = run(r, sudoSh("systemctl restart ssh.socket"))
			_ = restoreFile(r, backup, sshdConfigPath)
			return nil, fmt.Errorf("重启 ssh.socket 失败，已回滚: %w", err)
		}
		res.AddStep("ssh.socket 已重启，新监听端口 %d", port)
	} else {
		if _, err := restartSSHDService(r); err != nil {
			_ = restoreFile(r, backup, sshdConfigPath)
			_, _ = restartSSHDService(r)
			return nil, fmt.Errorf("重启 SSH 服务失败，已回滚: %w", err)
		}
		res.AddStep("SSH 服务已重启")
	}

	// 校验新端口是否真的在监听；失败则完整回滚。
	ok := false
	for i := 0; i < 10; i++ {
		time.Sleep(200 * time.Millisecond)
		ports, known := listeningPorts(r)
		if known {
			ok = ports[port]
			if ok {
				break
			}
			continue
		}
		// 无法读取监听状态时，用 sshd -T 作为退路。
		eff, _, err := sshdEffective(r, sshd)
		if err == nil {
			for _, v := range eff["port"] {
				var p int
				if _, e := fmt.Sscanf(strings.TrimSpace(v), "%d", &p); e == nil && p == port {
					ok = true
				}
			}
			break
		}
	}

	if !ok {
		_ = restoreFile(r, backup, sshdConfigPath)
		if socketMode {
			_ = removeFileRoot(r, sshSocketDropIn)
			_, _ = run(r, sudoSh("systemctl daemon-reload"))
			_, _ = run(r, sudoSh("systemctl restart ssh.socket"))
		} else {
			_, _ = restartSSHDService(r)
		}
		return nil, fmt.Errorf("新端口 %d 未处于监听状态，已自动回滚到原配置（备份: %s）", port, backup)
	}

	res.AddStep("已确认端口 %d 处于监听状态", port)
	if socketMode {
		res.AddWarning("套接字激活模式下现有连接通常保持，但新连接必须使用端口 %d", port)
	} else {
		res.AddWarning("当前会话不会被断开，但新连接必须使用端口 %d", port)
	}
	res.AddWarning("建议保留当前终端，另开一个终端验证新端口可登录后再关闭旧会话")
	return res, nil
}

// --- 认证方式切换 ---

func hasAuthorizedKeys(r Runner) bool {
	cmd := `sh -c 'test -s "$HOME/.ssh/authorized_keys" || test -s "$HOME/.ssh/authorized_keys2"'`
	_, err := r.Run(cmd)
	return err == nil
}

func authDropInContent(password, pubkey bool) string {
	return fmt.Sprintf(`# 由 GuardShell 管理，请勿手工修改
PasswordAuthentication %s
PubkeyAuthentication %s
`, yesNo(password), yesNo(pubkey))
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// setAuth 统一处理认证方式变更，包含互锁保护、校验与回滚。
func setAuth(r Runner, key string, enable, force bool) (*Result, error) {
	ensureSSHDPrivSep(r)
	st, err := ReportSSH(r)
	if err != nil {
		return nil, err
	}

	if strings.EqualFold(key, "PasswordAuthentication") && !enable && !force {
		if !st.PubkeyAuthentication {
			return nil, errors.New("拒绝关闭密码登录：PubkeyAuthentication 当前为 no，关闭后将无法登录。如确认要继续，请使用强制模式")
		}
		if !hasAuthorizedKeys(r) {
			return nil, errors.New("拒绝关闭密码登录：当前用户没有可用的 ~/.ssh/authorized_keys，关闭后将无法登录。如确认要继续，请使用强制模式")
		}
	}
	if strings.EqualFold(key, "PubkeyAuthentication") && !enable && !force {
		if !st.PasswordAuthentication {
			return nil, errors.New("拒绝关闭公钥登录：PasswordAuthentication 当前为 no，关闭后将无法登录。如确认要继续，请使用强制模式")
		}
	}

	text, exists, err := readFile(r, sshdConfigPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("未找到 %s", sshdConfigPath)
	}
	sshd, err := sshdBinary(r)
	if err != nil {
		return nil, err
	}

	newPassword := st.PasswordAuthentication
	newPubkey := st.PubkeyAuthentication
	if strings.EqualFold(key, "PasswordAuthentication") {
		newPassword = enable
	} else {
		newPubkey = enable
	}

	mode := "启用"
	if !enable {
		mode = "关闭"
	}
	res := &Result{Message: fmt.Sprintf("已%s %s", mode, key)}

	backup, err := backupFile(r, sshdConfigPath)
	if err != nil {
		return nil, fmt.Errorf("修改认证方式前备份失败，已中止: %w", err)
	}
	res.Backup = backup
	res.AddStep("已备份配置到 %s", backup)

	// 主配置与 drop-in 同时写入，确保在两种 Include 拓扑下都生效（sshd 多数指令“首次出现生效”）。
	newText := applyDirectiveToConfig(text, "PasswordAuthentication", yesNo(newPassword))
	newText = applyDirectiveToConfig(newText, "PubkeyAuthentication", yesNo(newPubkey))
	if err := writeFileRoot(r, sshdConfigPath, newText); err != nil {
		return nil, err
	}

	dropInWritten := false
	if configIncludesDropInDir(text) {
		if err := writeFileRoot(r, guardshellDropIn, authDropInContent(newPassword, newPubkey)); err != nil {
			_ = restoreFile(r, backup, sshdConfigPath)
			return nil, err
		}
		dropInWritten = true
		res.AddStep("已写入 %s", guardshellDropIn)
	} else {
		res.AddWarning("主配置未 Include sshd_config.d，已仅修改 " + sshdConfigPath)
	}
	res.AddStep("已写入 %s 配置", key)

	if out, err := run(r, sudoSh(sshd+" -t")); err != nil {
		_ = restoreFile(r, backup, sshdConfigPath)
		if dropInWritten {
			_ = removeFileRoot(r, guardshellDropIn)
		}
		return nil, fmt.Errorf("sshd 配置语法校验失败，已自动回滚: %v; 输出: %s", err, out)
	}
	res.AddStep("sshd -t 语法校验通过")

	if _, err := reloadSSHDService(r); err != nil {
		_ = restoreFile(r, backup, sshdConfigPath)
		if dropInWritten {
			_ = removeFileRoot(r, guardshellDropIn)
		}
		_, _ = restartSSHDService(r)
		return nil, fmt.Errorf("重载 SSH 服务失败，已自动回滚: %w", err)
	}
	res.AddStep("SSH 服务已重载配置")

	// 用 sshd -T 验证最终生效值，避免 drop-in 覆盖导致“以为改了其实没改”。
	eff, _, effErr := sshdEffective(r, sshd)
	if effErr == nil {
		got, ok := effBool(eff, key)
		if !ok || got != enable {
			_ = restoreFile(r, backup, sshdConfigPath)
			if dropInWritten {
				_ = removeFileRoot(r, guardshellDropIn)
			}
			_, _ = reloadSSHDService(r)
			return nil, fmt.Errorf("配置未生效：期望 %s %s，实际为 %q；已回滚。请检查 sshd_config.d 中的其他覆盖文件", key, yesNo(enable), strings.Join(eff[strings.ToLower(key)], " "))
		}
		res.AddStep("sshd -T 验证生效：%s %s", key, yesNo(enable))
	} else {
		res.AddWarning("无法通过 sshd -T 复核生效值：%v", effErr)
	}

	if strings.EqualFold(key, "PasswordAuthentication") && !enable {
		res.AddWarning("密码登录已关闭，请保持当前会话并立即用密钥新开一个会话验证")
	}
	return res, nil
}

// SetPasswordAuth 开启或关闭密码登录。
func SetPasswordAuth(r Runner, enable, force bool) (*Result, error) {
	return setAuth(r, "PasswordAuthentication", enable, force)
}

// SetPubkeyAuth 开启或关闭公钥登录。
func SetPubkeyAuth(r Runner, enable, force bool) (*Result, error) {
	return setAuth(r, "PubkeyAuthentication", enable, force)
}

// TogglePasswordAuth 切换密码登录状态。
func TogglePasswordAuth(r Runner) (*Result, error) {
	st, err := ReportSSH(r)
	if err != nil {
		return nil, err
	}
	return SetPasswordAuth(r, !st.PasswordAuthentication, true)
}

// TogglePubkeyAuth 切换公钥登录状态。
func TogglePubkeyAuth(r Runner) (*Result, error) {
	st, err := ReportSSH(r)
	if err != nil {
		return nil, err
	}
	return SetPubkeyAuth(r, !st.PubkeyAuthentication, true)
}

var sshdBackupPattern = regexp.MustCompile(`^/etc/ssh/sshd_config\.guardshell-\d{8}-\d{6}\.bak$`)

// RestoreSSHDBackup 从备份恢复 sshd_config，并做语法校验与重载，失败自动回滚。
func RestoreSSHDBackup(r Runner, backup string) (*Result, error) {
	if !sshdBackupPattern.MatchString(backup) {
		return nil, fmt.Errorf("非法的备份路径: %q", backup)
	}
	sshd, err := sshdBinary(r)
	if err != nil {
		return nil, err
	}
	if _, exists, err := readFile(r, backup); err != nil || !exists {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("备份文件不存在: %s", backup)
	}

	res := &Result{Message: "已从备份恢复 SSH 配置"}
	// 恢复前再备份一次当前配置，保证恢复动作本身可回滚。
	preBackup, err := backupFile(r, sshdConfigPath)
	if err != nil {
		return nil, fmt.Errorf("恢复前备份当前配置失败: %w", err)
	}
	res.Backup = preBackup
	res.AddStep("已备份当前配置到 %s", preBackup)

	if err := restoreFile(r, backup, sshdConfigPath); err != nil {
		return nil, err
	}
	res.AddStep("已用 %s 覆盖 %s", backup, sshdConfigPath)

	if out, err := run(r, sudoSh(sshd+" -t")); err != nil {
		_ = restoreFile(r, preBackup, sshdConfigPath)
		return nil, fmt.Errorf("备份配置语法校验失败，已回滚到恢复前状态: %v; 输出: %s", err, out)
	}
	res.AddStep("sshd -t 语法校验通过")

	if _, err := reloadSSHDService(r); err != nil {
		_ = restoreFile(r, preBackup, sshdConfigPath)
		_, _ = reloadSSHDService(r)
		return nil, fmt.Errorf("重载 SSH 服务失败，已回滚: %w", err)
	}
	res.AddStep("SSH 服务已重载")
	res.AddWarning("恢复的配置可能改变端口或认证方式，请保持当前会话并另开终端验证")
	return res, nil
}
