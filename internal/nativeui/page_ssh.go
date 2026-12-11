package nativeui

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"ssh-security-panel/internal/security"
)

type sshPage struct {
	status   *fyne.Container
	port     *widget.Entry
	passAuth *widget.Check
	pubAuth  *widget.Check
}

var sshUI = &sshPage{}

func (g *App) sshView() fyne.CanvasObject {
	s := sshUI
	if s.status == nil {
		s.status = container.NewVBox(widget.NewLabel("正在加载…"))
		s.port = widget.NewEntry()
		s.passAuth = widget.NewCheck("启用密码登录", nil)
		s.pubAuth = widget.NewCheck("启用公钥登录", nil)
	}
	ops := container.NewVBox(
		widget.NewLabel("修改 SSH 端口"),
		container.NewBorder(nil, nil, nil, widget.NewButton("修改端口", func() { g.changePort(s.port.Text) }), s.port),
		hint("修改前请确认云厂商/防火墙已放行新端口，避免把自己锁在门外。"),
		widget.NewSeparator(),
		widget.NewLabel("认证方式"),
		s.passAuth,
		s.pubAuth,
		widget.NewButton("应用认证设置", func() { g.applyAuth(s.passAuth.Checked, s.pubAuth.Checked) }),
		widget.NewSeparator(),
		widget.NewButton("重启 sshd", func() {
			if !g.requireConn() {
				return
			}
			g.runResult("重启 sshd", func(r security.Runner) (*security.Result, error) {
				return security.RestartSSHD(r)
			}, g.refreshSSH)
		}),
	)
	head := container.NewVBox(
		heading("SSH 加固"),
		hint("读取远端 /etc/ssh/sshd_config 及其 Include 片段，所有变更自动备份并执行 sshd -t 校验。"),
	)
	return container.NewVBox(head, container.NewGridWithColumns(2,
		card("服务状态", s.status),
		card("变更操作", ops),
	))
}

func (g *App) refreshSSH() {
	if g.conn == nil {
		return
	}
	s := sshUI
	if s.status == nil {
		return
	}
	r := g.conn.Executor
	go func() {
		st, err := security.ReportSSH(r)
		fyne.Do(func() {
			if err != nil {
				g.setBox(s.status, []fyne.CanvasObject{banner("danger", err.Error())})
				return
			}
			ports := make([]string, 0, len(st.Ports))
			for _, p := range st.Ports {
				ports = append(ports, strconv.Itoa(p))
			}
			rows := []fyne.CanvasObject{
				rowBadge("守护进程", st.DaemonActive, "运行中", "未运行"),
				rowBadge("Socket 激活", st.SocketActive, "是", "否"),
				kvRow("监听端口", strings.Join(ports, ", ")),
				kvRow("配置文件", st.ConfigPath),
				kvRow("Include", strings.Join(st.Includes, ", ")),
				kvRow("root 登录", st.PermitRootLogin),
				kvRow("生效方式", st.EffectiveFrom),
				kvRow("systemd 单元", st.Unit),
			}
			for _, w := range st.Warnings {
				rows = append(rows, banner("warn", w))
			}
			g.setBox(s.status, rows)
			s.port.SetText(st.Port)
			s.passAuth.SetChecked(st.PasswordAuthentication)
			s.pubAuth.SetChecked(st.PubkeyAuthentication)
		})
	}()
}

func (g *App) changePort(raw string) {
	if !g.requireConn() {
		return
	}
	port, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || port < 1 || port > 65535 {
		dialog.ShowError(errors.New("端口必须是 1-65535 之间的整数"), g.win)
		return
	}
	msg := fmt.Sprintf("将 sshd 监听端口改为 %d？\n\n修改会自动备份、校验并重启 sshd；当前 SSH 会话不会断开，但请确保防火墙与云安全组放行新端口。", port)
	dialog.ShowConfirm("确认修改端口", msg, func(ok bool) {
		if !ok {
			return
		}
		g.audit.Add("ssh.change_port", fmt.Sprint(port), "", "attempt")
		g.runResult("修改 SSH 端口", func(r security.Runner) (*security.Result, error) {
			return security.ChangeSSHPort(r, port)
		}, g.refreshSSH)
	}, g.win)
}

func (g *App) applyAuth(pass, pub bool) {
	if !g.requireConn() {
		return
	}
	g.runResult("应用认证设置", func(rr security.Runner) (*security.Result, error) {
		res1, err := security.SetPasswordAuth(rr, pass, false)
		if err != nil {
			return res1, err
		}
		res2, err := security.SetPubkeyAuth(rr, pub, false)
		if err != nil {
			return res2, err
		}
		combined := &security.Result{Steps: append(res1.Steps, res2.Steps...), Warnings: append(res1.Warnings, res2.Warnings...)}
		return combined, nil
	}, g.refreshSSH)
}

// runResult 在后台执行一次远端安全操作并以对话框展示结果。
func (g *App) runResult(verb string, fn func(security.Runner) (*security.Result, error), after func()) {
	if g.conn == nil {
		return
	}
	r := g.conn.Executor
	g.setStatus(verb + "…")
	go func() {
		res, err := fn(r)
		fyne.Do(func() {
			g.status.SetText("")
			if err != nil {
				g.audit.Add("remote.operation", verb, "", "fail")
				dialog.ShowError(err, g.win)
				if after != nil {
					after()
				}
				return
			}
			g.audit.Add("remote.operation", verb, "", "ok")
			steps := []string{}
			if res != nil {
				if res.Message != "" {
					steps = append(steps, res.Message)
				}
				steps = append(steps, res.Steps...)
			}
			var warns []string
			if res != nil {
				warns = res.Warnings
			}
			g.showResult(verb, steps, warns)
			if after != nil {
				after()
			}
		})
	}()
}
