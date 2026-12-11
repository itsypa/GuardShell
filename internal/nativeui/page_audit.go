package nativeui

import (
	"fmt"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

var auditList = container.NewVBox()

func (g *App) auditView() fyne.CanvasObject {
	head := container.NewVBox(
		heading("审计日志"),
		hint("记录本机 GuardShell 发起的连接与远端操作，不包含密码、私钥或私钥口令。日志文件：audit.log"),
	)
	refreshBtn := widget.NewButton("刷新", g.refreshAudit)
	return container.NewVBox(head, refreshBtn, card("最近 200 条", auditList))
}

func (g *App) refreshAudit() {
	entries := g.audit.Recent(200)
	fyne.Do(func() {
		auditList.RemoveAll()
		if len(entries) == 0 {
			auditList.Add(widget.NewLabel("暂无审计记录。"))
			return
		}
		for _, e := range entries {
			line := fmt.Sprintf("%s  %-16s %-22s %s", e.Time, e.Action, e.Target, e.Outcome)
			if e.User != "" {
				line += "  用户 " + e.User
			}
			auditList.Add(mono(line))
		}
	})
}
