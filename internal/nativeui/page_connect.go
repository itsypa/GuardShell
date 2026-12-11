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

	"ssh-security-panel/internal/sshconn"
	"ssh-security-panel/ui"
)

type connectPage struct {
	app   *App
	name  *widget.Entry
	host  *widget.Entry
	port  *widget.Entry
	user  *widget.Entry
	key   *widget.Entry
	pass  *widget.Entry
	phr   *widget.Entry
	trust *widget.Check

	profileBox *fyne.Container
}

func newConnectPage(a *App) *connectPage {
	p := &connectPage{app: a}
	p.name = widget.NewEntry()
	p.name.SetPlaceHolder("例如：生产数据库机")
	p.host = widget.NewEntry()
	p.host.SetPlaceHolder("192.168.1.10 或 example.com")
	p.port = widget.NewEntry()
	p.port.SetText("22")
	p.user = widget.NewEntry()
	p.user.SetPlaceHolder("root 或 ubuntu")
	p.key = widget.NewEntry()
	p.key.SetPlaceHolder("默认 ~/.ssh/id_ed25519（留空则使用密码）")
	p.pass = widget.NewPasswordEntry()
	p.phr = widget.NewPasswordEntry()
	p.trust = widget.NewCheck("信任未记录的主机指纹（不推荐；默认先比较指纹）", nil)
	p.profileBox = container.NewVBox()
	return p
}

func (p *connectPage) view() fyne.CanvasObject {
	form := container.NewVBox(
		widget.NewLabel("配置名称（可选，保存后出现在右侧列表中）"),
		p.name,
		widget.NewLabel("主机"),
		p.host,
		container.NewGridWithColumns(2,
			container.NewVBox(widget.NewLabel("端口"), p.port),
			container.NewVBox(widget.NewLabel("用户名"), p.user),
		),
		widget.NewLabel("私钥路径（留空则使用密码）"),
		container.NewBorder(nil, nil, nil, widget.NewButton("浏览…", p.pickKey), p.key),
		widget.NewLabel("密码（仅保留在内存中，不落盘）"),
		p.pass,
		widget.NewLabel("私钥口令（可选）"),
		p.phr,
		p.trust,
	)
	buttons := container.NewHBox(
		widget.NewButton("连接", func() { p.submit(false) }),
		widget.NewButton("仅保存配置", p.saveOnly),
	)

	left := card("连接信息", container.NewVBox(form, widget.NewSeparator(), buttons))
	p.refreshProfiles()
	right := card("已保存的配置", p.profileBox)

	head := container.NewVBox(
		heading("连接 SSH 服务器"),
		hint("GuardShell 通过 SSH 管理远端 SSH 配置、Fail2ban 与防火墙。首次连接需要确认主机指纹；"+
			"修改 SSH 端口、Fail2ban 与防火墙需要 sudo 权限（推荐 root 或配置 NOPASSWD sudo）。"),
	)
	grid := container.NewGridWithColumns(2, left, right)
	return container.NewVBox(head, grid)
}

func (p *connectPage) pickKey() {
	d := dialog.NewFileOpen(func(r fyne.URIReadCloser, err error) {
		if err != nil || r == nil {
			return
		}
		p.key.SetText(r.URI().Path())
		_ = r.Close()
	}, p.app.win)
	d.Show()
}

func (p *connectPage) cfg() (sshconn.Config, error) {
	host := strings.TrimSpace(p.host.Text)
	user := strings.TrimSpace(p.user.Text)
	if host == "" || user == "" {
		return sshconn.Config{}, errors.New("请填写主机与用户名")
	}
	port := 22
	if v := strings.TrimSpace(p.port.Text); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return sshconn.Config{}, errors.New("端口必须是 1-65535 之间的整数")
		}
		port = n
	}
	return sshconn.Config{
		Host:            host,
		Port:            port,
		User:            user,
		KeyPath:         strings.TrimSpace(p.key.Text),
		Password:        p.pass.Text,
		Passphrase:      p.phr.Text,
		TrustNewHostKey: p.trust.Checked,
		KnownHostsPath:  p.app.opts.KnownHostsPath,
		Timeout:         p.app.opts.Timeout,
	}, nil
}

func (p *connectPage) submit(trust bool) {
	cfg, err := p.cfg()
	if err != nil {
		dialog.ShowError(err, p.app.win)
		return
	}
	cfg.TrustNewHostKey = trust || p.trust.Checked
	name := strings.TrimSpace(p.name.Text)
	label := name
	if label == "" {
		label = fmt.Sprintf("%s@%s:%d", cfg.User, cfg.Host, cfg.Port)
	}
	p.app.setStatus("正在连接 " + cfg.Host)
	go func() {
		conn, cerr := p.app.mgr.Connect(cfg)
		fyne.Do(func() {
			p.app.status.SetText("")
			if cerr != nil {
				var unknown *sshconn.UnknownHostKeyError
				var mismatch *sshconn.HostKeyMismatchError
				switch {
				case errors.As(cerr, &unknown):
					p.app.audit.Add("ssh.connect", cfg.Host, cfg.User, "fail")
					p.confirmTOFU(cfg, unknown)
				case errors.As(cerr, &mismatch):
					dialog.ShowError(fmt.Errorf("主机指纹不一致：配置中为 %s，服务器返回 %s。可能存在中间人攻击，请先人工核实。", mismatch.Known, mismatch.Fingerprint), p.app.win)
				default:
					p.app.audit.Add("ssh.connect", cfg.Host, cfg.User, "fail")
					dialog.ShowError(cerr, p.app.win)
				}
				return
			}
			p.onConnected(conn, cfg, name, label)
		})
	}()
}

func (p *connectPage) confirmTOFU(cfg sshconn.Config, unknown *sshconn.UnknownHostKeyError) {
	msg := fmt.Sprintf("首次连接 %s。\n服务器公钥类型：%s\nSHA256 指纹：%s\n\n请通过机房控制台、云厂商页面等可信渠道核对指纹后再确认。", cfg.Host, unknown.KeyType, unknown.Fingerprint)
	dialog.ShowConfirm("确认主机指纹", msg, func(ok bool) {
		if !ok {
			return
		}
		cfg.TrustNewHostKey = true
		p.submit(true)
	}, p.app.win)
}

func (p *connectPage) onConnected(conn *sshconn.Connection, cfg sshconn.Config, name, label string) {
	p.app.conn = conn
	p.app.connLabel = label
	p.app.audit.Add("ssh.connect", conn.Target(), cfg.User, "ok")
	if name != "" {
		if err := p.app.profiles.Save(ui.Profile{Name: name, Host: cfg.Host, Port: cfg.Port, User: cfg.User, KeyPath: cfg.KeyPath}); err != nil {
			dialog.ShowError(err, p.app.win)
		}
	}
	p.app.updateConnState()
	p.app.setPage("dashboard")
}

func (p *connectPage) saveOnly() {
	cfg, err := p.cfg()
	if err != nil {
		dialog.ShowError(err, p.app.win)
		return
	}
	name := strings.TrimSpace(p.name.Text)
	if name == "" {
		dialog.ShowError(errors.New("保存配置需要填写配置名称"), p.app.win)
		return
	}
	if err := p.app.profiles.Save(ui.Profile{Name: name, Host: cfg.Host, Port: cfg.Port, User: cfg.User, KeyPath: cfg.KeyPath}); err != nil {
		dialog.ShowError(err, p.app.win)
		return
	}
	p.refreshProfiles()
	dialog.ShowInformation("已保存", "连接配置“"+name+"”已保存。", p.app.win)
}

func (p *connectPage) refreshProfiles() {
	if p.profileBox == nil {
		return
	}
	p.profileBox.RemoveAll()
	list := p.app.profiles.List()
	if len(list) == 0 {
		l := widget.NewLabel("还没有保存的配置。填写上方表单并连接或“仅保存配置”即可。")
		l.Wrapping = fyne.TextWrapWord
		p.profileBox.Add(l)
		return
	}
	for _, prof := range list {
		prof := prof
		name := widget.NewButton(prof.Name, func() {
			p.name.SetText(prof.Name)
			p.host.SetText(prof.Host)
			p.port.SetText(strconv.Itoa(prof.Port))
			p.user.SetText(prof.User)
			p.key.SetText(prof.KeyPath)
		})
		name.Alignment = widget.ButtonAlignLeading
		del := widget.NewButton("删除", func() {
			if err := p.app.profiles.Delete(prof.Name); err != nil {
				dialog.ShowError(err, p.app.win)
				return
			}
			p.refreshProfiles()
		})
		row := container.NewBorder(nil, nil, nil, del, name)
		p.profileBox.Add(row)
	}
}
