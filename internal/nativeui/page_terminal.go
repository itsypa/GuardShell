package nativeui

import (
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

type terminalPage struct {
	app     *App
	out     *widget.Entry
	cmd     *widget.Entry
	history []string
	buf     strings.Builder
}

func newTerminalPage(a *App) *terminalPage {
	t := &terminalPage{app: a}
	t.out = widget.NewMultiLineEntry()
	t.out.Wrapping = fyne.TextWrapBreak
	t.cmd = widget.NewEntry()
	t.cmd.SetPlaceHolder("输入命令，回车执行（以当前登录用户身份，不自动 sudo）")
	t.cmd.OnSubmitted = func(string) { t.run() }
	return t
}

func (t *terminalPage) view() fyne.CanvasObject {
	head := container.NewVBox(
		heading("终端"),
		hint("命令通过当前 SSH 连接执行，stdout 与 stderr 合并展示；长时间运行的交互式命令请使用 SSH 客户端。"),
	)
	outScroll := container.NewVScroll(t.out)
	outScroll.SetMinSize(fyne.NewSize(900, 420))
	input := container.NewBorder(nil, nil, nil,
		container.NewHBox(
			widget.NewButton("执行", t.run),
			widget.NewButton("清空", func() {
				t.buf.Reset()
				t.out.SetText("")
			}),
		), t.cmd)
	return container.NewVBox(head, card("输出", outScroll), card("命令", input))
}

func (t *terminalPage) append(text string) {
	t.buf.WriteString(text)
	t.out.SetText(t.buf.String())
	t.out.CursorRow = strings.Count(t.buf.String(), "\n")
	t.out.Refresh()
}

func (t *terminalPage) run() {
	if !t.app.requireConn() {
		return
	}
	cmd := strings.TrimSpace(t.cmd.Text)
	if cmd == "" {
		return
	}
	t.cmd.SetText("")
	t.history = append(t.history, cmd)
	t.append("$ " + cmd + "\n")
	t.app.setStatus("执行命令…")
	exec := t.app.conn.Executor
	start := time.Now()
	go func() {
		out, err := exec.Run(cmd)
		fyne.Do(func() {
			t.app.status.SetText("")
			t.append(string(out))
			if err != nil {
				t.append("[命令失败] " + err.Error() + "\n")
			}
			t.append(fmt.Sprintf("[耗时 %s]\n\n", time.Since(start).Round(time.Millisecond)))
			t.app.audit.Add("terminal.exec", cmd, "", outcome(err))
		})
	}()
}

func outcome(err error) string {
	if err != nil {
		return "fail"
	}
	return "ok"
}
