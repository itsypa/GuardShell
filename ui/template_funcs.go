package ui

import (
	"fmt"
	"html/template"
	"os"
	"path"
	"strings"
	"time"
)

func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"yesno": func(b bool) string {
			if b {
				return "是"
			}
			return "否"
		},
		"dash": func(s string) string {
			if strings.TrimSpace(s) == "" {
				return "—"
			}
			return s
		},
		"join":    strings.Join,
		"lower":   strings.ToLower,
		"pathdir": path.Dir,
		"bytesize": func(n int64) string {
			if n < 1024 {
				return fmt.Sprintf("%d B", n)
			}
			units := []string{"KiB", "MiB", "GiB", "TiB"}
			v := float64(n)
			unit := ""
			for _, u := range units {
				v /= 1024
				unit = u
				if v < 1024 {
					break
				}
			}
			return fmt.Sprintf("%.1f %s", v, unit)
		},
		"mib": func(n int64) string {
			return fmt.Sprintf("%d MiB", n>>20)
		},
		"timefmt": func(v any) string {
			switch t := v.(type) {
			case time.Time:
				if t.IsZero() {
					return "—"
				}
				return t.Format("2006-01-02 15:04")
			case string:
				if t == "" {
					return "—"
				}
				if parsed, err := time.Parse(time.RFC3339, t); err == nil {
					return parsed.Local().Format("2006-01-02 15:04")
				}
				return t
			default:
				return fmt.Sprint(v)
			}
		},
		"ports": func(ports []int) string {
			if len(ports) == 0 {
				return "—"
			}
			parts := make([]string, 0, len(ports))
			for _, p := range ports {
				parts = append(parts, fmt.Sprintf("%d", p))
			}
			return strings.Join(parts, ", ")
		},
		"defaultPort": func(p int) int {
			if p <= 0 {
				return 22
			}
			return p
		},
		"initial": func(s string) string {
			if s == "" {
				return "?"
			}
			return strings.ToUpper(s[:1])
		},
		"hasPrefix": strings.HasPrefix,
		"eqfold":    strings.EqualFold,
		"shortHash": func(s string) string {
			if len(s) > 16 {
				return s[:16] + "…"
			}
			return s
		},
	}
}

// pageBase 是所有页面的公共数据。
type pageBase struct {
	Title          string
	Active         string
	CSRF           string
	ConnLabel      string
	Flashes        []flash
	Version        string
	KnownHostsPath string
	PendingFP      string
	PendingType    string
	ShowTrust      bool
}

func baseFor(sess *session, title, active, connLabel, version, khPath string) pageBase {
	return pageBase{
		Title:          title,
		Active:         active,
		CSRF:           sess.csrf,
		ConnLabel:      connLabel,
		Flashes:        nil,
		Version:        version,
		KnownHostsPath: khPath,
	}
}

func currentOSUser() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	if u := os.Getenv("USERNAME"); u != "" {
		return u
	}
	return ""
}
