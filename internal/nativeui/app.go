package nativeui

import (
	"image/color"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/widget"

	"ssh-security-panel/internal/sshconn"
)

// App 是桌面端主窗口与各页面的共享状态。
type App struct {
	opts     Options
	mgr      *sshconn.Manager
	profiles *profileStore
	audit    *auditLog

	win       fyne.Window
	conn      *sshconn.Connection
	connLabel string
	page      string

	nav           map[string]*widget.Button
	body          *fyne.Container
	connPill      *canvas.Text
	status        *widget.Label
	clock         *canvas.Text
	disconnectBtn *widget.Button

	cp *connectPage
	fp *filesPage
	tp *terminalPage

	dashHost *fyne.Container
	dashSSH  *fyne.Container
	dashFW   *fyne.Container
	dashF2B  *fyne.Container
}

var navGroups = []struct {
	title  string
	groups []struct{ id, label string }
}{
	{"主机", []struct{ id, label string }{{"dashboard", "总览"}, {"connect", "连接"}}},
	{"SSH", []struct{ id, label string }{{"ssh", "加固"}, {"terminal", "终端"}, {"audit", "审计"}}},
	{"防火墙", []struct{ id, label string }{{"firewall", "防火墙"}, {"fail2ban", "封禁"}}},
	{"文件", []struct{ id, label string }{{"files", "文件"}}},
}

// Run 启动自绘桌面窗口，阻塞直到窗口关闭。
func Run(opts Options) error {
	a := app.NewWithID("com.guardshell.desktop")
	a.Settings().SetTheme(newTheme())

	g := &App{opts: opts}
	g.mgr = newManager(opts)
	store, err := newProfileStore(opts.ProfilesPath)
	if err != nil {
		return err
	}
	g.profiles = store
	g.audit = &auditLog{path: opts.AuditPath}
	g.cp = newConnectPage(g)
	g.fp = newFilesPage(g)
	g.tp = newTerminalPage(g)

	g.win = a.NewWindow("GuardShell")
	g.win.Resize(fyne.NewSize(1280, 860))
	g.win.CenterOnScreen()
	g.win.SetContent(g.buildShell())
	g.setPage("connect")
	g.startClock()

	g.win.SetCloseIntercept(func() {
		if g.conn != nil {
			_ = g.mgr.Close(g.conn.ID)
			g.conn = nil
		}
		g.win.Close()
	})
	g.win.ShowAndRun()
	return nil
}

// fixedWidth 让侧边栏固定宽度并撑满高度。
type fixedWidth struct{ width float32 }

func (f *fixedWidth) MinSize(objs []fyne.CanvasObject) fyne.Size {
	h := float32(0)
	for _, o := range objs {
		ms := o.MinSize()
		if ms.Height > h {
			h = ms.Height
		}
	}
	return fyne.NewSize(f.width, h)
}

func (f *fixedWidth) Layout(objs []fyne.CanvasObject, size fyne.Size) {
	for _, o := range objs {
		o.Move(fyne.NewPos(0, 0))
		o.Resize(fyne.NewSize(size.Width, size.Height))
	}
}

func (g *App) buildShell() fyne.CanvasObject {
	g.nav = map[string]*widget.Button{}
	sidebar := container.NewVBox()
	sidebar.Add(layout.NewSpacer())
	for _, group := range navGroups {
		lbl := canvas.NewText(group.title, colMuted)
		lbl.TextSize = 11
		lbl.TextStyle = fyne.TextStyle{Bold: true}
		sidebar.Add(container.NewPadded(lbl))
		for _, item := range group.groups {
			id := item.id
			btn := widget.NewButton(item.label, func() { g.setPage(id) })
			btn.Importance = widget.LowImportance
			btn.Alignment = widget.ButtonAlignLeading
			g.nav[id] = btn
			sidebar.Add(container.NewGridWrap(fyne.NewSize(166, 38), btn))
		}
		sidebar.Add(layout.NewSpacer())
	}

	logo := canvas.NewText("GS", colAccent)
	logo.TextSize = 15
	logo.TextStyle = fyne.TextStyle{Bold: true}
	logoBox := container.NewStack(canvas.NewCircle(color.NRGBA{R: 0x1b, G: 0x2a, B: 0x41, A: 0xff}), container.NewCenter(logo))

	brand := canvas.NewText("GuardShell", colText)
	brand.TextSize = 22
	brand.TextStyle = fyne.TextStyle{Bold: true}
	sub := canvas.NewText("SSH 安全面板", colMuted)
	sub.TextSize = 12

	titleBox := container.NewVBox(brand, sub)

	g.connPill = canvas.NewText("● 未连接", colMuted)
	g.connPill.TextSize = 13
	g.status = widget.NewLabel("")
	g.clock = canvas.NewText(time.Now().Format("2006-01-02 15:04"), colMuted)
	g.clock.TextSize = 13

	g.disconnectBtn = widget.NewButton("断开", func() { g.disconnect() })
	g.disconnectBtn.Disable()
	headRight := container.NewHBox(g.status, g.connPill, g.disconnectBtn, g.clock)

	header := container.NewBorder(nil, nil, container.NewHBox(logoBox, titleBox), headRight, layout.NewSpacer())
	headerWrap := container.NewVBox(container.NewPadded(header), widget.NewSeparator())

	left := container.New(&fixedWidth{width: 178}, container.NewPadded(sidebar))
	leftBG := container.NewStack(canvas.NewRectangle(color.NRGBA{R: 0x0d, G: 0x16, B: 0x27, A: 0xff}), left)

	g.body = container.NewMax()
	content := container.NewStack(canvas.NewRectangle(colBG), container.NewPadded(g.body))

	return container.NewBorder(headerWrap, nil, leftBG, nil, content)
}

// setPage 切换页面并高亮导航。
func (g *App) setPage(id string) {
	if id != "connect" && g.conn == nil {
		dialog.ShowInformation("连接不可用", "尚未连接服务器，请先在“连接”页登录。", g.win)
		id = "connect"
	}
	g.page = id
	var obj fyne.CanvasObject
	switch id {
	case "connect":
		obj = g.cp.view()
	case "dashboard":
		obj = g.dashboardView()
	case "ssh":
		obj = g.sshView()
	case "fail2ban":
		obj = g.fail2banView()
	case "firewall":
		obj = g.firewallView()
	case "terminal":
		obj = g.tp.view()
	case "files":
		obj = g.fp.view()
	case "audit":
		obj = g.auditView()
	default:
		obj = g.cp.view()
	}
	g.body.RemoveAll()
	g.body.Add(container.NewVScroll(obj))
	for key, btn := range g.nav {
		important := key == id
		btn.Importance = widget.LowImportance
		if important {
			btn.Importance = widget.HighImportance
		}
		btn.Refresh()
	}
	if id == "dashboard" {
		g.refreshDashboard()
	}
	if id == "ssh" {
		g.refreshSSH()
	}
	if id == "fail2ban" {
		g.refreshFail2ban()
	}
	if id == "firewall" {
		g.refreshFirewall()
	}
	if id == "audit" {
		g.refreshAudit()
	}
	if id == "files" {
		g.fp.refresh()
	}
}

func (g *App) setStatus(msg string) {
	fyne.Do(func() { g.status.SetText(msg) })
}

func (g *App) updateConnState() {
	fyne.Do(func() {
		if g.conn != nil {
			g.connPill.Color = colOK
			g.connPill.Text = "● " + g.connLabel
			g.disconnectBtn.Enable()
		} else {
			g.connPill.Text = "● 未连接"
			g.connPill.Color = colMuted
			g.disconnectBtn.Disable()
		}
		g.connPill.Refresh()
	})
}

func (g *App) disconnect() {
	if g.conn == nil {
		return
	}
	label := g.connLabel
	_ = g.mgr.Close(g.conn.ID)
	g.conn = nil
	g.connLabel = ""
	g.audit.Add("ssh.disconnect", label, "", "ok")
	g.updateConnState()
	if g.page != "connect" {
		g.setPage("connect")
	}
	dialog.ShowInformation("已断开", "已断开 "+label+" 的连接。", g.win)
}

func (g *App) startClock() {
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for range ticker.C {
			fyne.Do(func() {
				g.clock.Text = time.Now().Format("2006-01-02 15:04")
				g.clock.Refresh()
			})
		}
	}()
}

// requireConn 在未连接时提示并返回 false。
func (g *App) requireConn() bool {
	if g.conn == nil {
		dialog.ShowInformation("连接不可用", "尚未连接服务器，请先在“连接”页登录。", g.win)
		return false
	}
	return true
}

// ---------- 通用小部件 ----------

func heading(text string) fyne.CanvasObject {
	t := canvas.NewText(text, colText)
	t.TextSize = 22
	t.TextStyle = fyne.TextStyle{Bold: true}
	return t
}

func subheading(text string) fyne.CanvasObject {
	t := canvas.NewText(text, colText)
	t.TextSize = 15
	t.TextStyle = fyne.TextStyle{Bold: true}
	return t
}

func hint(text string) fyne.CanvasObject {
	l := widget.NewLabel(text)
	l.Wrapping = fyne.TextWrapWord
	l.TextStyle = fyne.TextStyle{}
	l.Importance = widget.LowImportance
	return l
}

func mono(text string) fyne.CanvasObject {
	l := widget.NewLabel(text)
	l.Wrapping = fyne.TextWrapBreak
	l.TextStyle = fyne.TextStyle{Monospace: true}
	return l
}

func card(title string, content fyne.CanvasObject) fyne.CanvasObject {
	bg := canvas.NewRectangle(colPanel)
	bg.CornerRadius = 10
	inner := container.NewVBox()
	if title != "" {
		inner.Add(subheading(title))
		inner.Add(widget.NewSeparator())
	}
	inner.Add(content)
	return container.NewStack(bg, container.NewPadded(inner))
}

func kvRow(label, value string) fyne.CanvasObject {
	k := canvas.NewText(label, colMuted)
	k.TextSize = 13
	v := widget.NewLabel(value)
	v.Wrapping = fyne.TextWrapWord
	return container.NewBorder(nil, nil, container.NewGridWrap(fyne.NewSize(150, 22), container.NewCenter(k)), nil, v)
}

func banner(kind, text string) fyne.CanvasObject {
	bgCol := color.NRGBA{R: 0x1b, G: 0x2a, B: 0x41, A: 0xff}
	fg := colText
	switch kind {
	case "danger":
		bgCol = color.NRGBA{R: 0x3b, G: 0x16, B: 0x1b, A: 0xff}
		fg = color.NRGBA{R: 0xfe, G: 0xca, B: 0xca, A: 0xff}
	case "ok":
		bgCol = color.NRGBA{R: 0x0f, G: 0x2e, B: 0x24, A: 0xff}
		fg = color.NRGBA{R: 0xa7, G: 0xf3, B: 0xd0, A: 0xff}
	case "warn":
		bgCol = color.NRGBA{R: 0x3a, G: 0x2a, B: 0x0b, A: 0xff}
		fg = color.NRGBA{R: 0xfd, G: 0xe6, B: 0x8a, A: 0xff}
	}
	bg := canvas.NewRectangle(bgCol)
	bg.CornerRadius = 8
	l := widget.NewLabel(text)
	l.Wrapping = fyne.TextWrapWord
	txt := canvas.NewText("", fg)
	_ = txt
	label := widget.NewLabelWithStyle(text, fyne.TextAlignLeading, fyne.TextStyle{})
	label.Wrapping = fyne.TextWrapWord
	label.Importance = widget.MediumImportance
	return container.NewStack(bg, container.NewPadded(container.NewHBox(label)))
}

func stepList(steps []string) fyne.CanvasObject {
	box := container.NewVBox()
	for _, s := range steps {
		l := widget.NewLabel("• " + s)
		l.Wrapping = fyne.TextWrapWord
		box.Add(l)
	}
	return box
}

// showResult 以对话框展示一次远端操作的结果（步骤 + 警告）。
func (g *App) showResult(title string, steps, warnings []string) {
	box := container.NewVBox()
	if len(steps) > 0 {
		box.Add(stepList(steps))
	}
	if len(warnings) > 0 {
		box.Add(banner("warn", strings.Join(warnings, "\n")))
	}
	if len(steps) == 0 && len(warnings) == 0 {
		box.Add(widget.NewLabel("操作完成。"))
	}
	scroll := container.NewVScroll(box)
	scroll.SetMinSize(fyne.NewSize(460, 260))
	dialog.ShowCustom(title, "关闭", scroll, g.win)
}

func (g *App) showError(err error) {
	if err == nil {
		return
	}
	dialog.ShowError(err, g.win)
}

// runAsync 在后台执行 fn，并用 fyne.Do 回到 UI 线程处理结果。
func (g *App) runAsync(verb string, fn func() (interface{}, error), done func(interface{}, error)) {
	g.setStatus(verb + "…")
	go func() {
		res, err := fn()
		fyne.Do(func() {
			g.status.SetText("")
			done(res, err)
		})
	}()
}

// promptString 弹出单行输入框，确认后回调非空值。
func (g *App) promptString(title, label, initial string, okText string, cb func(string)) {
	entry := widget.NewEntry()
	entry.SetText(initial)
	form := container.NewVBox(widget.NewLabel(label), entry)
	d := dialog.NewCustomConfirm(title, okText, "取消", form, func(ok bool) {
		if !ok {
			return
		}
		v := strings.TrimSpace(entry.Text)
		if v == "" {
			return
		}
		cb(v)
	}, g.win)
	d.Resize(fyne.NewSize(420, 180))
	d.Show()
}
