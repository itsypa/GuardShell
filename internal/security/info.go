package security

import (
	"fmt"
	"strings"
)

// HostInfo 是远主机基础信息，用于面板展示。
type HostInfo struct {
	Hostname   string
	OS         string
	Kernel     string
	Uptime     string
	User       string
	Home       string
	IsRoot     bool
	SudoOK     bool
	SudoReason string
	SSHClient  string
	Arch       string
}

// CollectInfo 一次性采集主机基础信息。
func CollectInfo(r Runner) (HostInfo, error) {
	script := `echo "HOSTNAME=$(hostname 2>/dev/null)"
echo "OS=$(. /etc/os-release 2>/dev/null && printf '%s' "$PRETTY_NAME")"
echo "KERNEL=$(uname -r 2>/dev/null)"
echo "ARCH=$(uname -m 2>/dev/null)"
echo "UPTIME=$(uptime -p 2>/dev/null || uptime 2>/dev/null)"
echo "USER=$(id -un 2>/dev/null)"
echo "HOME=$HOME"
echo "UID=$(id -u 2>/dev/null)"
echo "SSHCLIENT=${SSH_CONNECTION%% *}"
if sudo -n true >/dev/null 2>&1; then echo "SUDO=ok"; else echo "SUDO=fail"; fi`

	out, err := r.Run("sh -c " + shellQuote(script))
	if err != nil {
		return HostInfo{}, &CommandError{Command: "采集主机信息", Output: strings.TrimSpace(string(out)), Err: err}
	}

	info := HostInfo{}
	for _, line := range strings.Split(string(out), "\n") {
		idx := strings.Index(line, "=")
		if idx <= 0 {
			continue
		}
		key, val := line[:idx], line[idx+1:]
		switch key {
		case "HOSTNAME":
			info.Hostname = val
		case "OS":
			info.OS = val
		case "KERNEL":
			info.Kernel = val
		case "ARCH":
			info.Arch = val
		case "UPTIME":
			info.Uptime = val
		case "USER":
			info.User = val
		case "HOME":
			info.Home = val
		case "UID":
			info.IsRoot = strings.TrimSpace(val) == "0"
		case "SSHCLIENT":
			info.SSHClient = val
		case "SUDO":
			info.SudoOK = strings.TrimSpace(val) == "ok"
		}
	}
	if !info.SudoOK {
		info.SudoReason = "远端 sudo 需要密码或不可用：GuardShell 依赖免密 sudo（NOPASSWD）执行系统管理操作"
	}
	return info, nil
}

// RunCommand 在远端执行一条命令，返回合并输出。
// 这是面板里的“命令控制台”，等同于登录后的 shell，属于高危入口。
func RunCommand(r Runner, cmd string) (string, error) {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return "", fmt.Errorf("命令不能为空")
	}
	if len(cmd) > 4096 {
		return "", fmt.Errorf("命令过长（最多 4096 字符）")
	}
	out, err := r.Run(cmd)
	if err != nil {
		if isTimeoutErr(err) {
			return string(out), err
		}
		return string(out), &CommandError{Command: cmd, Output: strings.TrimRight(string(out), "\n"), Err: err}
	}
	return string(out), nil
}

func isTimeoutErr(err error) bool {
	type timeouter interface{ Timeout() bool }
	if t, ok := err.(timeouter); ok && t.Timeout() {
		return true
	}
	return strings.Contains(err.Error(), "超时")
}
