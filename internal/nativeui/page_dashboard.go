package nativeui

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"ssh-security-panel/internal/security"
)

func (g *App) dashBox() fyne.CanvasObject { return nil }

func badge(ok bool, on, off string) *canvas.Text {
	t := canvas.NewText(off, colDanger)
	if ok {
		t.Text = on
		t.Color = colOK
	}
	t.TextSize = 13
	return t
}

func (g *App) dashboardView() fyne.CanvasObject {
	g.dashHost = container.NewVBox(widget.NewLabel("正在加载…"))
	g.dashSSH = container.NewVBox(widget.NewLabel("正在加载…"))
	g.dashFW = container.NewVBox(widget.NewLabel("正在加载…"))
	g.dashF2B = container.NewVBox(widget.NewLabel("正在加载…"))

	grid := container.NewGridWithColumns(2,
		card("主机信息", g.dashHost),
		card("SSH 服务", g.dashSSH),
		card("防火墙", g.dashFW),
		card("Fail2ban", g.dashF2B),
	)
	head := container.NewVBox(
		heading("总览"),
		hint("远端服务器的实时安全状态。所有信息通过当前 SSH 连接采集。"),
	)
	return container.NewVBox(head, grid, card("快捷入口", container.NewHBox(
		widget.NewButton("SSH 加固", func() { g.setPage("ssh") }),
		widget.NewButton("终端", func() { g.setPage("terminal") }),
		widget.NewButton("防火墙", func() { g.setPage("firewall") }),
		widget.NewButton("封禁管理", func() { g.setPage("fail2ban") }),
		widget.NewButton("文件管理", func() { g.setPage("files") }),
		widget.NewButton("审计日志", func() { g.setPage("audit") }),
	)))
}

func (g *App) refreshDashboard() {
	if g.conn == nil || g.dashHost == nil {
		return
	}
	r := g.conn.Executor
	go func() {
		info, ierr := security.CollectInfo(r)
		ssh, serr := security.ReportSSH(r)
		fw, ferr := security.DetectFirewall(r)
		f2b, berr := security.ReportFail2ban(r)
		fyne.Do(func() {
			if ierr == nil {
				rows := []fyne.CanvasObject{
					kvRow("主机名", info.Hostname),
					kvRow("系统", info.OS+", 内核 "+info.Kernel),
					kvRow("架构", info.Arch),
					kvRow("登录用户", info.User),
					kvRow("运行时长", info.Uptime),
				}
				g.setBox(g.dashHost, rows)
			} else {
				g.setBox(g.dashHost, []fyne.CanvasObject{banner("danger", ierr.Error())})
			}
			if serr == nil {
				ports := make([]string, 0, len(ssh.Ports))
				for _, p := range ssh.Ports {
					ports = append(ports, fmt.Sprint(p))
				}
				rows := []fyne.CanvasObject{
					rowBadge("守护进程", ssh.DaemonActive || ssh.SocketActive, "运行中", "未运行"),
					kvRow("监听端口", strings.Join(ports, ", ")),
					rowBadge("密码登录", ssh.PasswordAuthentication, "已启用", "已禁用"),
					rowBadge("公钥登录", ssh.PubkeyAuthentication, "已启用", "已禁用"),
					kvRow("root 登录", ssh.PermitRootLogin),
					kvRow("生效方式", ssh.EffectiveFrom),
				}
				if len(ssh.Warnings) > 0 {
					rows = append(rows, banner("warn", strings.Join(ssh.Warnings, "\n")))
				}
				g.setBox(g.dashSSH, rows)
			} else {
				g.setBox(g.dashSSH, []fyne.CanvasObject{banner("danger", serr.Error())})
			}
			if ferr == nil {
				rows := []fyne.CanvasObject{
					rowBadge("防火墙", fw.Active, string(fw.Kind)+" 已启用", string(fw.Kind)+" 未启用"),
					kvRow("详情", fw.Details),
					kvRow("封禁规则", fmt.Sprint(len(fw.Blocked))),
					kvRow("放行规则", fmt.Sprint(len(fw.Allowed))),
				}
				g.setBox(g.dashFW, rows)
			} else {
				g.setBox(g.dashFW, []fyne.CanvasObject{banner("danger", ferr.Error())})
			}
			if berr == nil {
				var rows []fyne.CanvasObject
				if !f2b.Installed {
					rows = append(rows, banner("warn", "未检测到 fail2ban。"))
				} else {
					rows = append(rows, rowBadge("服务", f2b.Running, "运行中", "未运行"))
					rows = append(rows, kvRow("版本", f2b.Version))
					for _, jail := range f2b.Jails {
						rows = append(rows, kvRow("jail "+jail.Jail, fmt.Sprintf("当前封禁 %d / 累计 %d", jail.CurrentlyBanned, jail.TotalBanned)))
					}
					if len(f2b.Jails) == 0 {
						rows = append(rows, kvRow("jail", "无"))
					}
				}
				g.setBox(g.dashF2B, rows)
			} else {
				g.setBox(g.dashF2B, []fyne.CanvasObject{banner("danger", berr.Error())})
			}
		})
	}()
}

func rowBadge(label string, ok bool, on, off string) fyne.CanvasObject {
	k := canvas.NewText(label, colMuted)
	k.TextSize = 13
	return container.NewBorder(nil, nil, container.NewGridWrap(fyne.NewSize(150, 22), container.NewCenter(k)), nil, badge(ok, on, off))
}

func (g *App) setBox(box *fyne.Container, rows []fyne.CanvasObject) {
	box.RemoveAll()
	for _, r := range rows {
		box.Add(r)
	}
	box.Refresh()
}
