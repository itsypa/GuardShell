package ui

import (
	"errors"
	"net/http"
	"path"
	"strings"

	"ssh-security-panel/internal/filemgr"
	"ssh-security-panel/internal/security"
)

// --- fail2ban ---

type fail2banData struct {
	pageBase
	Status security.Fail2banStatus
	Error  string
}

func (s *Server) handleFail2banPage(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	st, err := security.ReportFail2ban(conn.Executor)
	data := fail2banData{
		pageBase: s.dataFor(sess, conn, "Fail2ban", "fail2ban"),
		Status:   st,
	}
	if err != nil {
		data.Error = err.Error()
	}
	s.render(w, "fail2ban", data)
}

func (s *Server) handleFail2banBan(w http.ResponseWriter, r *http.Request) {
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
	jail := strings.TrimSpace(r.FormValue("jail"))
	ip := strings.TrimSpace(r.FormValue("ip"))
	force := r.FormValue("force") == "on"
	res, err := security.BanIP(conn.Executor, jail, ip, force)
	if err != nil {
		s.record(sess, conn, "fail2ban.ban", jail+" "+ip, "失败: "+err.Error())
		s.flashError(sess, "封禁失败", err)
	} else {
		s.record(sess, conn, "fail2ban.ban", jail+" "+ip, "成功")
		s.flashResult(sess, "封禁完成", res)
	}
	http.Redirect(w, r, "/fail2ban", http.StatusSeeOther)
}

func (s *Server) handleFail2banUnban(w http.ResponseWriter, r *http.Request) {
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
	jail := strings.TrimSpace(r.FormValue("jail"))
	ip := strings.TrimSpace(r.FormValue("ip"))
	res, err := security.UnbanIP(conn.Executor, jail, ip)
	if err != nil {
		s.record(sess, conn, "fail2ban.unban", jail+" "+ip, "失败: "+err.Error())
		s.flashError(sess, "解封失败", err)
	} else {
		s.record(sess, conn, "fail2ban.unban", jail+" "+ip, "成功")
		s.flashResult(sess, "解封完成", res)
	}
	http.Redirect(w, r, "/fail2ban", http.StatusSeeOther)
}

func (s *Server) handleFail2banUnbanAll(w http.ResponseWriter, r *http.Request) {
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
	jail := strings.TrimSpace(r.FormValue("jail"))
	res, err := security.UnbanAll(conn.Executor, jail)
	if err != nil {
		s.record(sess, conn, "fail2ban.unban-all", jail, "失败: "+err.Error())
		s.flashError(sess, "批量解封失败", err)
	} else {
		s.record(sess, conn, "fail2ban.unban-all", jail, "成功")
		s.flashResult(sess, "批量解封完成", res)
	}
	http.Redirect(w, r, "/fail2ban", http.StatusSeeOther)
}

func (s *Server) handleFail2banParam(w http.ResponseWriter, r *http.Request) {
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
	jail := strings.TrimSpace(r.FormValue("jail"))
	param := strings.TrimSpace(r.FormValue("param"))
	value := strings.TrimSpace(r.FormValue("value"))
	res, err := security.SetFail2banParam(conn.Executor, jail, param, value)
	if err != nil {
		s.record(sess, conn, "fail2ban.param", jail+" "+param+"="+value, "失败: "+err.Error())
		s.flashError(sess, "参数调整失败", err)
	} else {
		s.record(sess, conn, "fail2ban.param", jail+" "+param+"="+value, "成功")
		s.flashResult(sess, "参数调整完成", res)
	}
	http.Redirect(w, r, "/fail2ban", http.StatusSeeOther)
}

func (s *Server) handleFail2banWhitelist(w http.ResponseWriter, r *http.Request) {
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
	ip := strings.TrimSpace(r.FormValue("ip"))
	action := r.FormValue("action")
	var (
		res *security.Result
		err error
	)
	switch action {
	case "add":
		res, err = security.AddWhitelist(conn.Executor, ip)
	case "remove":
		res, err = security.RemoveWhitelist(conn.Executor, ip)
	default:
		err = errors.New("未知的白名单操作")
	}
	if err != nil {
		s.record(sess, conn, "fail2ban.whitelist."+action, ip, "失败: "+err.Error())
		s.flashError(sess, "白名单操作失败", err)
	} else {
		s.record(sess, conn, "fail2ban.whitelist."+action, ip, "成功")
		s.flashResult(sess, "白名单更新完成", res)
	}
	http.Redirect(w, r, "/fail2ban", http.StatusSeeOther)
}

// --- 防火墙 ---

type firewallData struct {
	pageBase
	Status security.FirewallStatus
	Error  string
}

func (s *Server) handleFirewallPage(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	st, err := security.DetectFirewall(conn.Executor)
	data := firewallData{
		pageBase: s.dataFor(sess, conn, "防火墙", "firewall"),
		Status:   st,
	}
	if err != nil {
		data.Error = err.Error()
	}
	s.render(w, "firewall", data)
}

func (s *Server) handleFirewallBlock(w http.ResponseWriter, r *http.Request) {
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
	ip := strings.TrimSpace(r.FormValue("ip"))
	force := r.FormValue("force") == "on"
	res, err := security.BlockIP(conn.Executor, ip, force)
	if err != nil {
		s.record(sess, conn, "firewall.block", ip, "失败: "+err.Error())
		s.flashError(sess, "封禁失败", err)
	} else {
		s.record(sess, conn, "firewall.block", ip, "成功")
		s.flashResult(sess, "封禁完成", res)
	}
	http.Redirect(w, r, "/firewall", http.StatusSeeOther)
}

func (s *Server) handleFirewallUnblock(w http.ResponseWriter, r *http.Request) {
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
	ip := strings.TrimSpace(r.FormValue("ip"))
	res, err := security.UnblockIP(conn.Executor, ip)
	if err != nil {
		s.record(sess, conn, "firewall.unblock", ip, "失败: "+err.Error())
		s.flashError(sess, "解除封禁失败", err)
	} else {
		s.record(sess, conn, "firewall.unblock", ip, "成功")
		s.flashResult(sess, "已解除封禁", res)
	}
	http.Redirect(w, r, "/firewall", http.StatusSeeOther)
}

func (s *Server) handleFirewallAllow(w http.ResponseWriter, r *http.Request) {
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
	ip := strings.TrimSpace(r.FormValue("ip"))
	res, err := security.AllowIP(conn.Executor, ip)
	if err != nil {
		s.record(sess, conn, "firewall.allow", ip, "失败: "+err.Error())
		s.flashError(sess, "放行失败", err)
	} else {
		s.record(sess, conn, "firewall.allow", ip, "成功")
		s.flashResult(sess, "已加入白名单", res)
	}
	http.Redirect(w, r, "/firewall", http.StatusSeeOther)
}

func (s *Server) handleFirewallDisallow(w http.ResponseWriter, r *http.Request) {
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
	ip := strings.TrimSpace(r.FormValue("ip"))
	res, err := security.DisallowIP(conn.Executor, ip)
	if err != nil {
		s.record(sess, conn, "firewall.disallow", ip, "失败: "+err.Error())
		s.flashError(sess, "取消放行失败", err)
	} else {
		s.record(sess, conn, "firewall.disallow", ip, "成功")
		s.flashResult(sess, "已取消放行", res)
	}
	http.Redirect(w, r, "/firewall", http.StatusSeeOther)
}

// --- 命令终端 ---

type terminalData struct {
	pageBase
	Output    string
	Command   string
	Failed    bool
	Truncated bool
}

const terminalMaxOutput = 128 << 10

func (s *Server) handleTerminalPage(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	data := terminalData{pageBase: s.dataFor(sess, conn, "命令终端", "terminal")}
	s.render(w, "terminal", data)
}

func (s *Server) handleTerminalRun(w http.ResponseWriter, r *http.Request) {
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
	cmd := strings.TrimSpace(r.FormValue("command"))
	out, err := security.RunCommand(conn.Executor, cmd)
	data := terminalData{
		pageBase: s.dataFor(sess, conn, "命令终端", "terminal"),
		Command:  cmd,
		Output:   out,
		Failed:   err != nil,
	}
	if err != nil {
		data.Output = out + "\n\n[错误] " + err.Error()
	}
	if len(data.Output) > terminalMaxOutput {
		data.Output = data.Output[:terminalMaxOutput] + "\n\n…（输出已截断）"
		data.Truncated = true
	}
	s.record(sess, conn, "terminal.run", cmd, map[bool]string{true: "失败", false: "成功"}[err != nil])
	s.render(w, "terminal", data)
}

// --- SFTP（预留能力演示）---

type sftpData struct {
	pageBase
	Path      string
	Parent    string
	Entries   []filemgr.Entry
	Preview   *filemgr.Preview
	Previewed bool
	Error     string
	OK        bool
}

// sftpTarget 解析用户请求的远端绝对路径，缺省为家目录。
func sftpTarget(r *http.Request, home string) (string, error) {
	p := strings.TrimSpace(r.URL.Query().Get("path"))
	if p == "" {
		return home, nil
	}
	if !strings.HasPrefix(p, "/") {
		return "", errors.New("请输入以 / 开头的绝对路径")
	}
	return path.Clean(p), nil
}

func (s *Server) handleSFTPPage(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	data := sftpData{pageBase: s.dataFor(sess, conn, "SFTP 文件浏览", "sftp")}
	client, err := filemgr.New(conn.Client)
	if err != nil {
		data.Error = err.Error()
		s.render(w, "sftp", data)
		return
	}
	defer client.Close()

	home, err := client.Getwd()
	if err != nil {
		data.Error = err.Error()
		s.render(w, "sftp", data)
		return
	}
	target, err := sftpTarget(r, home)
	if err != nil {
		data.Error = err.Error()
		data.Path = home
		s.render(w, "sftp", data)
		return
	}
	entries, err := client.List(target)
	if err != nil {
		data.Error = err.Error()
		data.Path = target
		s.render(w, "sftp", data)
		return
	}
	data.Path = target
	if target != "/" {
		data.Parent = path.Dir(target)
	}
	data.Entries = entries
	data.OK = true
	s.render(w, "sftp", data)
}

func (s *Server) handleSFTPView(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	data := sftpData{pageBase: s.dataFor(sess, conn, "SFTP 文件预览", "sftp")}
	p := strings.TrimSpace(r.URL.Query().Get("path"))
	if p == "" || !strings.HasPrefix(p, "/") {
		data.Error = "缺少有效的绝对文件路径"
		s.render(w, "sftp", data)
		return
	}
	p = path.Clean(p)
	data.Path = p

	client, err := filemgr.New(conn.Client)
	if err != nil {
		data.Error = err.Error()
		s.render(w, "sftp", data)
		return
	}
	defer client.Close()

	pv, err := client.PreviewFile(p, filemgr.DefaultPreviewBytes)
	if err != nil {
		data.Error = err.Error()
		s.render(w, "sftp", data)
		return
	}
	data.Preview = pv
	data.Previewed = true
	data.OK = true
	s.render(w, "sftp", data)
}

func (s *Server) handleSFTPTest(w http.ResponseWriter, r *http.Request) {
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
	client, err := filemgr.New(conn.Client)
	if err != nil {
		s.flashError(sess, "SFTP 测试失败", err)
		http.Redirect(w, r, "/sftp", http.StatusSeeOther)
		return
	}
	defer client.Close()
	cwd, err := client.Getwd()
	if err != nil {
		s.flashError(sess, "SFTP 测试失败", err)
		http.Redirect(w, r, "/sftp", http.StatusSeeOther)
		return
	}
	entries, err := client.List(cwd)
	if err != nil {
		s.flashError(sess, "SFTP 测试失败", err)
		http.Redirect(w, r, "/sftp", http.StatusSeeOther)
		return
	}
	s.record(sess, conn, "sftp.test", cwd, "成功")
	s.addFlash(sess, flash{
		Kind:    "success",
		Title:   "SFTP 会话建立成功",
		Message: "当前目录 " + cwd + "，共 " + itoa(len(entries)) + " 个条目。SFTP 为预留能力，暂未开放上传/下载。",
	})
	http.Redirect(w, r, "/sftp", http.StatusSeeOther)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// --- 审计 ---

type auditData struct {
	pageBase
	Entries  []auditEntry
	Profiles []Profile
}

func (s *Server) handleAuditPage(w http.ResponseWriter, r *http.Request) {
	sess := s.currentSession(w, r)
	data := auditData{
		pageBase: baseFor(sess, "审计日志", "audit", "", s.opts.Version, s.opts.KnownHostsPath),
		Entries:  s.audit.Recent(200),
		Profiles: s.profiles.List(),
	}
	if c, err := s.conn(sess); err == nil {
		data.ConnLabel = c.Target()
	}
	data.Flashes = s.takeFlashes(sess)
	s.render(w, "audit", data)
}
