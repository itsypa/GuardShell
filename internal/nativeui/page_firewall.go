package nativeui

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"ssh-security-panel/internal/security"
)

type fwPage struct {
	status *fyne.Container
	ip     *widget.Entry
	port   *widget.Entry
	force  *widget.Check
}

var fwUI = &fwPage{}

func (g *App) firewallView() fyne.CanvasObject {
	p := fwUI
	if p.status == nil {
		p.status = container.NewVBox(widget.NewLabel("正在加载…"))
		p.ip = widget.NewEntry()
		p.ip.SetPlaceHolder("IP 或 CIDR，例如 203.0.113.9 或 10.0.0.0/8")
		p.port = widget.NewEntry()
		p.port.SetPlaceHolder("端口号，例如 2222")
		p.force = widget.NewCheck("强制（目标包含当前 SSH 会话来源时跳过保护）", nil)
	}
	ops := container.NewVBox(
		p.ip,
		container.NewHBox(
			widget.NewButton("封禁", func() { g.fwBlock(p.ip.Text, false) }),
			widget.NewButton("解封", func() { g.fwUnblock(p.ip.Text) }),
			widget.NewButton("放行", func() { g.fwAllow(p.ip.Text) }),
			widget.NewButton("取消放行", func() { g.fwDisallow(p.ip.Text) }),
		),
		p.force,
		widget.NewSeparator(),
		widget.NewLabel("放行端口"),
		container.NewBorder(nil, nil, nil, widget.NewButton("放行端口", func() { g.fwOpenPort(p.port.Text) }), p.port),
		hint("ufw 默认启用情况下新端口需要放行；firewalld 使用 --add-port 并写入运行时配置。"),
	)
	head := container.NewVBox(
		heading("防火墙"),
		hint("自动识别 firewalld / ufw / iptables，并把 GuardShell 维护的规则标记为 GUARDSHELL 以便识别与回滚。"),
	)
	return container.NewVBox(head,
		container.NewGridWithColumns(2, card("状态与规则", p.status), card("封禁 / 放行", ops)),
	)
}

func (g *App) refreshFirewall() {
	if g.conn == nil || fwUI.status == nil {
		return
	}
	r := g.conn.Executor
	go func() {
		st, err := security.ListFirewallRules(r)
		fyne.Do(func() {
			if err != nil {
				g.setBox(fwUI.status, []fyne.CanvasObject{banner("danger", err.Error())})
				return
			}
			rows := []fyne.CanvasObject{
				rowBadge("防火墙", st.Active, string(st.Kind)+" 已启用", string(st.Kind)+" 未启用"),
				kvRow("详情", st.Details),
				kvRow("持久化", st.PersistHint),
			}
			for _, w := range st.Warnings {
				rows = append(rows, banner("warn", w))
			}
			if len(st.Blocked) > 0 {
				var names []string
				for _, b := range st.Blocked {
					names = append(names, b.Target)
				}
				rows = append(rows, kvRow("封禁规则", strings.Join(names, ", ")))
			} else {
				rows = append(rows, kvRow("封禁规则", "无"))
			}
			if len(st.Allowed) > 0 {
				var names []string
				for _, a := range st.Allowed {
					names = append(names, a.Target)
				}
				rows = append(rows, kvRow("放行规则", strings.Join(names, ", ")))
			} else {
				rows = append(rows, kvRow("放行规则", "无"))
			}
			g.setBox(fwUI.status, rows)
		})
	}()
}

func (g *App) fwBlock(ip string, force bool) {
	if !g.requireConn() {
		return
	}
	ip = strings.TrimSpace(ip)
	if ip == "" {
		dialog.ShowError(fmt.Errorf("请填写 IP 或 CIDR"), g.win)
		return
	}
	if !force && fwUI.force.Checked {
		force = true
	}
	g.setStatus("封禁 " + ip + "…")
	r := g.conn.Executor
	go func() {
		res, err := security.BlockIP(r, ip, force)
		fyne.Do(func() {
			g.status.SetText("")
			if err != nil {
				if !force && strings.Contains(err.Error(), "勾选强制") {
					dialog.ShowConfirm("操作会断开你的连接", err.Error()+"\n\n确定继续？", func(ok bool) {
						if ok {
							g.fwBlock(ip, true)
						}
					}, g.win)
					return
				}
				g.showError(err)
				return
			}
			g.audit.Add("firewall.block", ip, "", "ok")
			g.showResult("封禁 "+ip, resSteps(res), res.Warnings)
			g.refreshFirewall()
		})
	}()
}

func (g *App) fwUnblock(ip string) {
	ip = strings.TrimSpace(ip)
	g.fwSimple("解封", ip, func(r security.Runner) (*security.Result, error) {
		return security.UnblockIP(r, ip)
	}, g.refreshFirewall)
}

func (g *App) fwAllow(ip string) {
	ip = strings.TrimSpace(ip)
	g.fwSimple("放行", ip, func(r security.Runner) (*security.Result, error) {
		return security.AllowIP(r, ip)
	}, g.refreshFirewall)
}

func (g *App) fwDisallow(ip string) {
	ip = strings.TrimSpace(ip)
	g.fwSimple("取消放行", ip, func(r security.Runner) (*security.Result, error) {
		return security.DisallowIP(r, ip)
	}, g.refreshFirewall)
}

func (g *App) fwSimple(verb, ip string, fn func(security.Runner) (*security.Result, error), after func()) {
	if !g.requireConn() {
		return
	}
	if ip == "" {
		dialog.ShowError(fmt.Errorf("请填写 IP 或 CIDR"), g.win)
		return
	}
	g.runResult(verb+" "+ip, fn, after)
}

func (g *App) fwOpenPort(raw string) {
	if !g.requireConn() {
		return
	}
	var port int
	if _, err := fmt.Sscanf(strings.TrimSpace(raw), "%d", &port); err != nil || port < 1 || port > 65535 {
		dialog.ShowError(fmt.Errorf("端口必须是 1-65535 之间的整数"), g.win)
		return
	}
	g.runResult(fmt.Sprintf("放行端口 %d", port), func(r security.Runner) (*security.Result, error) {
		return security.OpenFirewallPort(r, port)
	}, g.refreshFirewall)
}

func resSteps(res *security.Result) []string {
	if res == nil {
		return nil
	}
	steps := []string{}
	if res.Message != "" {
		steps = append(steps, res.Message)
	}
	return append(steps, res.Steps...)
}
