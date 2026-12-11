package security

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	jailPattern = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)
	maxRetryRe  = regexp.MustCompile(`^[0-9]{1,6}$`)
	timeValueRe = regexp.MustCompile(`^(-1|[0-9]{1,9}[smhdw]?)$`)
)

// ValidatePort 校验 TCP 端口范围。
func ValidatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("端口必须在 1-65535 之间，当前为 %d", port)
	}
	return nil
}

// Target 表示一个被管理的 IP 或网段。
type Target struct {
	// Host 是单 IP 的字符串形式（网段时为其网络地址）。
	Host string
	// CIDR 始终带前缀长度，便于 iptables / firewalld 使用。
	CIDR string
	// Display 保留用户语义：单 IP 不带 /32，网段带前缀。
	Display string
	IPv6    bool
	Range   bool
}

// String 返回适合 fail2ban / ufw / firewalld 的写法。
func (t Target) String() string { return t.Display }

// ForIPTables 返回带前缀长度的写法。
func (t Target) ForIPTables() string { return t.CIDR }

// ParseTarget 严格解析 IPv4/IPv6 地址或 CIDR 网段。
// 这一步是阻止命令注入的关键：只有解析成功的值才会进入 shell 命令。
func ParseTarget(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, errors.New("IP 地址不能为空")
	}
	if len(s) > 64 {
		return Target{}, errors.New("IP 地址过长")
	}
	if strings.ContainsAny(s, " \t\r\n'\"`$;&|<>(){}[]*?!\\") {
		return Target{}, fmt.Errorf("IP 地址包含非法字符: %q", raw)
	}

	if strings.Contains(s, "/") {
		ip, network, err := net.ParseCIDR(s)
		if err != nil {
			return Target{}, fmt.Errorf("无效的 CIDR 网段: %s", s)
		}
		return Target{
			Host:    ip.String(),
			CIDR:    network.String(),
			Display: network.String(),
			IPv6:    network.IP.To4() == nil,
			Range:   true,
		}, nil
	}

	ip := net.ParseIP(s)
	if ip == nil {
		return Target{}, fmt.Errorf("无效的 IP 地址: %s", s)
	}
	canonical := ip.String()
	if ip.To4() != nil {
		return Target{Host: canonical, CIDR: canonical + "/32", Display: canonical, Range: false}, nil
	}
	return Target{Host: canonical, CIDR: canonical + "/128", Display: canonical, Range: false, IPv6: true}, nil
}

// ValidateIP 校验单个 IP（用于需要纯 IP 的场景）。
func ValidateIP(raw string) error {
	t, err := ParseTarget(raw)
	if err != nil {
		return err
	}
	if t.Range {
		return fmt.Errorf("此处需要单个 IP，而不是网段: %s", raw)
	}
	return nil
}

// ValidateJail 校验 fail2ban jail 名称。
func ValidateJail(jail string) error {
	if !jailPattern.MatchString(jail) {
		return fmt.Errorf("非法的 jail 名称: %q", jail)
	}
	return nil
}

var allowedFail2banParams = map[string]bool{
	"maxretry": true,
	"bantime":  true,
	"findtime": true,
}

// ValidateFail2banParam 校验参数名（白名单）。
func ValidateFail2banParam(param string) error {
	if !allowedFail2banParams[param] {
		return fmt.Errorf("不支持的 fail2ban 参数: %q（仅支持 maxretry / bantime / findtime）", param)
	}
	return nil
}

// ValidateFail2banValue 校验参数值，防止命令注入与离谱配置。
func ValidateFail2banValue(param, value string) error {
	value = strings.TrimSpace(value)
	if err := ValidateFail2banParam(param); err != nil {
		return err
	}
	switch param {
	case "maxretry":
		if !maxRetryRe.MatchString(value) {
			return fmt.Errorf("maxretry 必须是 1-100000 之间的整数，当前为 %q", value)
		}
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 100000 {
			return fmt.Errorf("maxretry 必须是 1-100000 之间的整数，当前为 %q", value)
		}
	default:
		if !timeValueRe.MatchString(value) {
			return fmt.Errorf("%s 必须是整数秒或带单位的时间（如 600、10m、1h、-1），当前为 %q", param, value)
		}
	}
	return nil
}
