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

type f2bPage struct {
	status  *fyne.Container
	jails   *fyne.Container
	banJail *widget.Entry
	banIP   *widget.Entry
	wlEntry *widget.Entry
}

var f2bUI = &f2bPage{}

func (g *App) fail2banView() fyne.CanvasObject {
	p := f2bUI
	if p.status == nil {
		p.status = container.NewVBox(widget.NewLabel("正在加载…"))
		p.jails = container.NewVBox()
		p.banJail = widget.NewEntry()
		p.banIP = widget.NewEntry()
		p.banIP.SetPlaceHolder("例如：203.0.113.9")
		p.wlEntry = widget.NewEntry()
		p.wlEntry.SetPlaceHolder("IP 或 CIDR")
	}
	head := container.NewVBox(
		heading("Fail2ban 封禁管理"),
		hint("读取 fail2ban-client status 与各 jail 详情；封禁/解封会写入审计日志。"),
	)
	banCard := card("手动封禁", container.NewVBox(
		widget.NewLabel("Jail"),
		p.banJail,
		widget.NewLabel("IP 地址"),
		p.banIP,
		widget.NewButton("封禁", func() { g.banManual(p.banJail.Text, p.banIP.Text, false) }),
		hint("服务端已封禁的 IP 需要加 force 才会再次执行，这里直接执行并展示结果。"),
	))
	wlCard := card("白名单", container.NewVBox(
		p.wlEntry,
		container.NewHBox(
			widget.NewButton("添加白名单", func() { g.whitelist(p.wlEntry.Text, true) }),
			widget.NewButton("移除白名单", func() { g.whitelist(p.wlEntry.Text, false) }),
		),
		hint("白名单写入 ignoreip，避免误封管理员地址。"),
	))
	return container.NewVBox(head,
		card("服务状态", p.status),
		card("Jail 与封禁列表", p.jails),
		container.NewGridWithColumns(2, banCard, wlCard),
	)
}

func (g *App) refreshFail2ban() {
	if g.conn == nil || f2bUI.status == nil {
		return
	}
	r := g.conn.Executor
	go func() {
		st, err := security.ReportFail2ban(r)
		fyne.Do(func() {
			if err != nil {
				g.setBox(f2bUI.status, []fyne.CanvasObject{banner("danger", err.Error())})
				return
			}
			if !st.Installed {
				g.setBox(f2bUI.status, []fyne.CanvasObject{banner("warn", "未检测到 fail2ban。")})
				f2bUI.jails.RemoveAll()
				f2bUI.jails.Add(widget.NewLabel("未安装 fail2ban。"))
				return
			}
			rows := []fyne.CanvasObject{
				rowBadge("服务", st.Running, "运行中", "未运行"),
				kvRow("版本", st.Version),
				kvRow("systemd 单元", st.ServiceUnit),
			}
			for _, w := range st.Warnings {
				rows = append(rows, banner("warn", w))
			}
			wl := "无"
			if len(st.Whitelist) > 0 {
				wl = strings.Join(st.Whitelist, ", ")
			}
			rows = append(rows, kvRow("白名单", wl))
			g.setBox(f2bUI.status, rows)

			f2bUI.jails.RemoveAll()
			if len(st.Jails) == 0 {
				f2bUI.jails.Add(widget.NewLabel("没有可用的 jail。"))
			}
			for i, j := range st.Jails {
				j := j
				if i == 0 && f2bUI.banJail.Text == "" {
					f2bUI.banJail.SetText(j.Jail)
				}
				box := container.NewVBox(
					rowBadge("jail "+j.Jail, j.CurrentlyBanned == 0, fmt.Sprintf("当前封禁 %d", j.CurrentlyBanned), fmt.Sprintf("当前封禁 %d", j.CurrentlyBanned)),
					kvRow("失败次数", fmt.Sprintf("当前 %d / 累计 %d", j.CurrentlyFailed, j.TotalFailed)),
					kvRow("累计封禁", fmt.Sprint(j.TotalBanned)),
					kvRow("参数", strings.Join(paramPairs(j.Params), "  ")),
				)
				if len(j.BannedIPs) == 0 {
					box.Add(hint("当前没有封禁的 IP。"))
				} else {
					for _, ip := range j.BannedIPs {
						ip := ip
						un := widget.NewButton("解封", func() { g.unban(j.Jail, ip) })
						row := container.NewBorder(nil, nil, nil, un, mono(ip))
						box.Add(row)
					}
					box.Add(widget.NewButton("全部解封 "+j.Jail, func() { g.unbanAll(j.Jail) }))
				}
				f2bUI.jails.Add(container.NewVBox(box, widget.NewSeparator()))
			}
			f2bUI.jails.Refresh()
		})
	}()
}

func paramPairs(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}

func (g *App) banManual(jail, ip string, force bool) {
	if !g.requireConn() {
		return
	}
	jail = strings.TrimSpace(jail)
	ip = strings.TrimSpace(ip)
	if jail == "" || ip == "" {
		dialog.ShowError(fmt.Errorf("请填写 jail 与 IP"), g.win)
		return
	}
	g.runResult("封禁 "+ip, func(r security.Runner) (*security.Result, error) {
		return security.BanIP(r, jail, ip, force)
	}, g.refreshFail2ban)
}

func (g *App) unban(jail, ip string) {
	if !g.requireConn() {
		return
	}
	g.runResult("解封 "+ip, func(r security.Runner) (*security.Result, error) {
		return security.UnbanIP(r, jail, ip)
	}, g.refreshFail2ban)
}

func (g *App) unbanAll(jail string) {
	if !g.requireConn() {
		return
	}
	dialog.ShowConfirm("全部解封", "解封 jail "+jail+" 中的全部 IP？", func(ok bool) {
		if !ok {
			return
		}
		g.runResult("全部解封 "+jail, func(r security.Runner) (*security.Result, error) {
			return security.UnbanAll(r, jail)
		}, g.refreshFail2ban)
	}, g.win)
}

func (g *App) whitelist(ip string, add bool) {
	if !g.requireConn() {
		return
	}
	ip = strings.TrimSpace(ip)
	if ip == "" {
		dialog.ShowError(fmt.Errorf("请填写 IP 或 CIDR"), g.win)
		return
	}
	verb := "移除白名单"
	fn := security.RemoveWhitelist
	if add {
		verb = "添加白名单"
		fn = security.AddWhitelist
	}
	g.runResult(verb+" "+ip, func(r security.Runner) (*security.Result, error) {
		return fn(r, ip)
	}, g.refreshFail2ban)
}
