package ui

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"ssh-security-panel/internal/security"
	"ssh-security-panel/internal/sshconn"
)

// --- 通用辅助 ---

func (s *Server) flashError(sess *session, title string, err error) {
	msg := "未知错误"
	if err != nil {
		msg = err.Error()
	}
	s.addFlash(sess, flash{Kind: "error", Title: title, Message: msg})
	if err != nil {
		s.logger.Error(title, "err", err)
	}
}

func (s *Server) flashResult(sess *session, title string, res *security.Result) {
	if res == nil {
		s.addFlash(sess, flash{Kind: "success", Title: title})
		return
	}
	f := flash{Kind: "success", Title: title, Steps: res.Steps, Warnings: res.Warnings}
	if res.Message != "" {
		f.Message = res.Message
	}
	s.addFlash(sess, f)
}

func (s *Server) flashFailure(sess *session, title string, err error) {
	s.flashError(sess, title, err)
}

func (s *Server) record(sess *session, conn *sshconn.Connection, action, target, outcome string) {
	user := ""
	if conn != nil {
		user = conn.Config.User
	}
	s.audit.Add(auditEntry{Action: action, Target: target, User: user, Outcome: outcome})
}

// parseForm 限制表单体积并解析。
func parseForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "表单解析失败", http.StatusBadRequest)
		return false
	}
	return true
}

// connFor 取出会话与连接，失败时已重定向。
func (s *Server) connFor(w http.ResponseWriter, r *http.Request) (*session, *sshconn.Connection, bool) {
	sess, ok := s.requireSession(w, r)
	if !ok {
		return nil, nil, false
	}
	conn, err := s.conn(sess)
	if err != nil {
		s.flashError(sess, "连接不可用", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return nil, nil, false
	}
	conn.Touch()
	return sess, conn, true
}

func (s *Server) dataFor(sess *session, conn *sshconn.Connection, title, active string) pageBase {
	label := ""
	if conn != nil {
		label = conn.Target()
	}
	b := baseFor(sess, title, active, label, s.opts.Version, s.opts.KnownHostsPath)
	b.Flashes = s.takeFlashes(sess)
	return b
}

// --- 连接页 ---

type connectData struct {
	pageBase
	Form      connectForm
	Profiles  []Profile
	ShowTrust bool
	TrustHost string
	TrustFP   string
	TrustType string
	IsWindows bool
}

type connectForm struct {
	Name       string
	Host       string
	Port       int
	User       string
	KeyPath    string
	Password   string
	Passphrase string
	Trust      bool
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(w, r)
	if sess.connID != "" {
		if _, ok := s.manager.Get(sess.connID); ok {
			http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
			return
		}
		sess.connID = ""
	}

	form := connectForm{Port: 22, User: currentOSUser()}
	if name := r.URL.Query().Get("profile"); name != "" {
		for _, p := range s.profiles.List() {
			if p.Name == name {
				form = connectForm{Name: p.Name, Host: p.Host, Port: p.Port, User: p.User, KeyPath: p.KeyPath}
			}
		}
	}
	if sess.pendingConfig != nil {
		c := sess.pendingConfig
		form = connectForm{Name: form.Name, Host: c.Host, Port: c.Port, User: c.User, KeyPath: c.KeyPath}
	}

	data := connectData{
		pageBase:  baseFor(sess, "连接服务器", "connect", "", s.opts.Version, s.opts.KnownHostsPath),
		Form:      form,
		Profiles:  s.profiles.List(),
		ShowTrust: sess.pendingConfig != nil,
		TrustHost: func() string {
			if sess.pendingConfig != nil {
				return sess.pendingConfig.Host
			}
			return ""
		}(),
		TrustFP:   sess.pendingFP,
		TrustType: sess.pendingType,
	}
	data.Flashes = s.takeFlashes(sess)
	s.render(w, "connect", data)
}

var hostPattern = regexp.MustCompile(`^[A-Za-z0-9._:%\-\[\]]+$`)

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !parseForm(w, r) {
		return
	}
	if err := s.checkCSRF(r, sess); err != nil {
		s.flashError(sess, "连接失败", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	// TOFU 确认分支：复用暂存的连接配置，避免用户重新输入密码。
	// 模板按钮使用 trust_action=confirm_trust/cancel_trust；同时兼容旧字段名。
	trustAction := r.FormValue("trust_action")
	if trustAction == "" {
		switch {
		case r.FormValue("confirm_trust") != "":
			trustAction = "confirm_trust"
		case r.FormValue("cancel_trust") != "":
			trustAction = "cancel_trust"
		}
	}
	if trustAction == "confirm_trust" && sess.pendingConfig != nil {
		cfg := *sess.pendingConfig
		cfg.TrustNewHostKey = true
		sess.pendingConfig = nil
		sess.pendingFP = ""
		sess.pendingType = ""
		s.finishConnect(w, r, sess, cfg)
		return
	}
	if trustAction == "cancel_trust" {
		sess.pendingConfig = nil
		sess.pendingFP = ""
		sess.pendingType = ""
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	form := connectForm{
		Name:       strings.TrimSpace(r.FormValue("name")),
		Host:       strings.TrimSpace(r.FormValue("host")),
		User:       strings.TrimSpace(r.FormValue("user")),
		KeyPath:    strings.TrimSpace(r.FormValue("key_path")),
		Password:   r.FormValue("password"),
		Passphrase: r.FormValue("passphrase"),
		Trust:      r.FormValue("trust") == "on",
	}
	port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	if err != nil {
		port = 22
	}
	if err := security.ValidatePort(port); err != nil {
		s.flashError(sess, "端口无效", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	form.Port = port

	if form.Host == "" || !hostPattern.MatchString(form.Host) {
		s.flashError(sess, "连接失败", errors.New("请填写合法的服务器地址（IP 或域名）"))
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if form.User == "" {
		s.flashError(sess, "连接失败", errors.New("请填写登录用户名"))
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	cfg := sshconn.Config{
		Host:            form.Host,
		Port:            form.Port,
		User:            form.User,
		KeyPath:         form.KeyPath,
		Password:        form.Password,
		Passphrase:      form.Passphrase,
		TrustNewHostKey: form.Trust,
		KnownHostsPath:  s.opts.KnownHostsPath,
	}
	if err := cfg.Validate(); err != nil {
		s.flashError(sess, "连接失败", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.finishConnect(w, r, sess, cfg)
}

func (s *Server) finishConnect(w http.ResponseWriter, r *http.Request, sess *session, cfg sshconn.Config) {
	conn, err := s.manager.Connect(cfg)
	if err != nil {
		var unk *sshconn.UnknownHostKeyError
		if errors.As(err, &unk) {
			sess.pendingConfig = &cfg
			sess.pendingFP = unk.Fingerprint
			sess.pendingType = unk.KeyType
			s.record(sess, nil, "connect", cfg.Label(), "未知主机密钥，等待用户确认")
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		s.record(sess, nil, "connect", cfg.Label(), "失败: "+err.Error())
		s.flashError(sess, "连接失败", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	sess.connID = conn.ID
	sess.pendingConfig = nil
	sess.pendingFP = ""
	sess.pendingType = ""
	s.record(sess, conn, "connect", cfg.Label(), "成功")
	s.addFlash(sess, flash{
		Kind:    "success",
		Title:   "已连接 " + cfg.Label(),
		Message: "SSH 会话已建立并缓存，后续操作复用该连接。",
	})
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !parseForm(w, r) {
		return
	}
	if err := s.checkCSRF(r, sess); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if sess.connID != "" {
		_ = s.manager.Close(sess.connID)
		sess.connID = ""
	}
	s.addFlash(sess, flash{Kind: "success", Title: "已断开连接"})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// --- 连接配置 ---

func (s *Server) handleProfileSave(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !parseForm(w, r) {
		return
	}
	if err := s.checkCSRF(r, sess); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	port, _ := strconv.Atoi(r.FormValue("port"))
	prof := Profile{
		Name:    strings.TrimSpace(r.FormValue("name")),
		Host:    strings.TrimSpace(r.FormValue("host")),
		Port:    port,
		User:    strings.TrimSpace(r.FormValue("user")),
		KeyPath: strings.TrimSpace(r.FormValue("key_path")),
	}
	if prof.Name == "" || prof.Host == "" || prof.User == "" {
		s.flashError(sess, "保存配置失败", errors.New("名称、地址、用户名均不能为空"))
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if err := s.profiles.Save(prof); err != nil {
		s.flashError(sess, "保存配置失败", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.addFlash(sess, flash{Kind: "success", Title: "已保存连接配置 " + prof.Name, Message: "出于安全考虑，密码与私钥口令不会被保存。"})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleProfileDelete(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !parseForm(w, r) {
		return
	}
	if err := s.checkCSRF(r, sess); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	name := r.FormValue("name")
	if err := s.profiles.Delete(name); err != nil {
		s.flashError(sess, "删除配置失败", err)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// --- 面板 ---

type dashboardData struct {
	pageBase
	Info   security.HostInfo
	SSH    security.SSHStatus
	F2B    security.Fail2banStatus
	FW     security.FirewallStatus
	Errors []string
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	ex := conn.Executor

	var (
		info    security.HostInfo
		sshSt   security.SSHStatus
		f2bSt   security.Fail2banStatus
		fwSt    security.FirewallStatus
		infoErr error
		sshErr  error
		f2bErr  error
		fwErr   error
	)

	done := make(chan struct{}, 4)
	go func() { info, infoErr = security.CollectInfo(ex); done <- struct{}{} }()
	go func() { sshSt, sshErr = security.ReportSSH(ex); done <- struct{}{} }()
	go func() { f2bSt, f2bErr = security.ReportFail2ban(ex); done <- struct{}{} }()
	go func() { fwSt, fwErr = security.DetectFirewall(ex); done <- struct{}{} }()
	for i := 0; i < 4; i++ {
		<-done
	}

	var errs []string
	for _, e := range []struct {
		name string
		err  error
	}{{"主机信息", infoErr}, {"SSH 状态", sshErr}, {"fail2ban", f2bErr}, {"防火墙", fwErr}} {
		if e.err != nil {
			errs = append(errs, e.name+": "+e.err.Error())
		}
	}

	data := dashboardData{
		pageBase: s.dataFor(sess, conn, "总览", "dashboard"),
		Info:     info,
		SSH:      sshSt,
		F2B:      f2bSt,
		FW:       fwSt,
		Errors:   errs,
	}
	s.render(w, "dashboard", data)
}

// --- SSH 页 ---

type sshData struct {
	pageBase
	Status  security.SSHStatus
	Backups []string
	Error   string
}

func (s *Server) handleSSHPage(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	st, err := security.ReportSSH(conn.Executor)
	data := sshData{
		pageBase: s.dataFor(sess, conn, "SSH 加固", "ssh"),
		Status:   st,
		Backups:  s.sshBackups(conn),
	}
	if err != nil {
		data.Error = err.Error()
	}
	s.render(w, "ssh", data)
}

func (s *Server) sshBackups(conn *sshconn.Connection) []string {
	out, err := conn.Executor.Run("sudo -n sh -c 'ls -1t /etc/ssh/sshd_config.guardshell-*.bak 2>/dev/null | head -n 20'")
	if err != nil {
		return nil
	}
	var backups []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			backups = append(backups, line)
		}
	}
	return backups
}

func (s *Server) handleSSHPort(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	if !parseForm(w, r) {
		return
	}
	if err := s.checkCSRF(r, sess); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	if err != nil {
		s.flashError(sess, "端口修改失败", errors.New("端口必须是数字"))
		http.Redirect(w, r, "/ssh", http.StatusSeeOther)
		return
	}
	res, err := security.ChangeSSHPort(conn.Executor, port)
	if err != nil {
		s.record(sess, conn, "ssh.port", strconv.Itoa(port), "失败: "+err.Error())
		s.flashError(sess, "端口修改失败", err)
	} else {
		s.record(sess, conn, "ssh.port", strconv.Itoa(port), "成功")
		s.flashResult(sess, "端口修改完成", res)
	}
	http.Redirect(w, r, "/ssh", http.StatusSeeOther)
}

func (s *Server) handleSSHAuth(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	if !parseForm(w, r) {
		return
	}
	if err := s.checkCSRF(r, sess); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	which := r.FormValue("which")
	enable := r.FormValue("enable") == "true"
	force := r.FormValue("force") == "on"

	var (
		res *security.Result
		err error
	)
	switch which {
	case "password":
		res, err = security.SetPasswordAuth(conn.Executor, enable, force)
	case "pubkey":
		res, err = security.SetPubkeyAuth(conn.Executor, enable, force)
	default:
		err = errors.New("未知的认证方式")
	}
	target := which + "=" + strconv.FormatBool(enable)
	if err != nil {
		s.record(sess, conn, "ssh.auth", target, "失败: "+err.Error())
		s.flashError(sess, "认证方式调整失败", err)
	} else {
		s.record(sess, conn, "ssh.auth", target, "成功")
		s.flashResult(sess, "认证方式调整完成", res)
	}
	http.Redirect(w, r, "/ssh", http.StatusSeeOther)
}

func (s *Server) handleSSHRestart(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	if !parseForm(w, r) {
		return
	}
	if err := s.checkCSRF(r, sess); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	res, err := security.RestartSSHD(conn.Executor)
	if err != nil {
		s.record(sess, conn, "ssh.restart", "-", "失败: "+err.Error())
		s.flashError(sess, "重启失败", err)
	} else {
		s.record(sess, conn, "ssh.restart", "-", "成功")
		s.flashResult(sess, "SSH 服务已重启", res)
	}
	http.Redirect(w, r, "/ssh", http.StatusSeeOther)
}

var backupPathRe = regexp.MustCompile(`^/etc/ssh/sshd_config\.guardshell-\d{8}-\d{6}\.bak$`)

func (s *Server) handleSSHRestore(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	if !parseForm(w, r) {
		return
	}
	if err := s.checkCSRF(r, sess); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	backup := strings.TrimSpace(r.FormValue("backup"))
	if !backupPathRe.MatchString(backup) {
		s.flashError(sess, "恢复失败", errors.New("非法的备份路径"))
		http.Redirect(w, r, "/ssh", http.StatusSeeOther)
		return
	}
	res, err := security.RestoreSSHDBackup(conn.Executor, backup)
	if err != nil {
		s.record(sess, conn, "ssh.restore", backup, "失败: "+err.Error())
		s.flashError(sess, "恢复失败", err)
	} else {
		s.record(sess, conn, "ssh.restore", backup, "成功")
		s.flashResult(sess, "配置已恢复", res)
	}
	http.Redirect(w, r, "/ssh", http.StatusSeeOther)
}
