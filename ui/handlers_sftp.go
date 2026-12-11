package ui

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"ssh-security-panel/internal/filemgr"
	"ssh-security-panel/internal/sshconn"
)

// --- SFTP 文件管理 ---

type sftpData struct {
	pageBase
	Path        string
	Parent      string
	Crumbs      []sftpCrumb
	Entries     []filemgr.Entry
	Preview     *filemgr.Preview
	Previewed   bool
	Error       string
	OK          bool
	CanEdit     bool
	UploadLimit int64
	EditLimit   int64
}

// sftpCrumb 是路径面包屑的一段。
type sftpCrumb struct {
	Name string
	Path string
}

func buildSftpCrumbs(p string) []sftpCrumb {
	crumbs := []sftpCrumb{{Name: "/", Path: "/"}}
	if p == "/" || p == "" {
		return crumbs
	}
	cur := ""
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		if seg == "" {
			continue
		}
		cur += "/" + seg
		crumbs = append(crumbs, sftpCrumb{Name: seg, Path: cur})
	}
	return crumbs
}

// sftpConn 建立 SFTP 会话；失败时已写入错误响应。
func (s *Server) sftpConn(w http.ResponseWriter, r *http.Request, title string) (*session, *sshconn.Connection, *filemgr.Client, bool) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return nil, nil, nil, false
	}
	client, err := filemgr.New(conn.Client)
	if err != nil {
		s.flashError(sess, "SFTP 会话失败", err)
		http.Redirect(w, r, "/sftp", http.StatusSeeOther)
		return nil, nil, nil, false
	}
	return sess, conn, client, true
}

func sftpPathRedirect(p string) string {
	return "/sftp?path=" + url.QueryEscape(p)
}

// sftpTarget 解析用户请求的远端绝对路径，缺省为家目录。
func sftpTarget(r *http.Request, home string) (string, error) {
	p := strings.TrimSpace(r.URL.Query().Get("path"))
	if p == "" {
		return home, nil
	}
	return filemgr.CleanRemotePath(p)
}

func (s *Server) handleSFTPPage(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	data := sftpData{
		pageBase:    s.dataFor(sess, conn, "SFTP 文件管理", "sftp"),
		UploadLimit: filemgr.MaxUploadBytes,
		EditLimit:   filemgr.MaxEditBytes,
	}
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
	data.Crumbs = buildSftpCrumbs(target)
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
	data := sftpData{
		pageBase:  s.dataFor(sess, conn, "SFTP 文件预览", "sftp"),
		EditLimit: filemgr.MaxEditBytes,
	}
	p := strings.TrimSpace(r.URL.Query().Get("path"))
	clean, err := filemgr.CleanRemotePath(p)
	if err != nil {
		data.Error = "缺少有效的绝对文件路径"
		s.render(w, "sftp", data)
		return
	}
	data.Path = clean

	client, err := filemgr.New(conn.Client)
	if err != nil {
		data.Error = err.Error()
		s.render(w, "sftp", data)
		return
	}
	defer client.Close()

	pv, err := client.PreviewFile(clean, filemgr.DefaultPreviewBytes)
	if err != nil {
		data.Error = err.Error()
		s.render(w, "sftp", data)
		return
	}
	data.Preview = pv
	data.Previewed = true
	data.OK = true
	data.CanEdit = !pv.Binary && !pv.TooLarge && !pv.Truncated && int64(len(pv.Text)) < filemgr.MaxEditBytes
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
		Message: "当前目录 " + cwd + "，共 " + strconv.Itoa(len(entries)) + " 个条目。可浏览、上传、下载、重命名、删除与在线编辑。",
	})
	http.Redirect(w, r, "/sftp", http.StatusSeeOther)
}

func (s *Server) handleSFTPUpload(w http.ResponseWriter, r *http.Request) {
	sess, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, filemgr.MaxUploadBytes+1<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		s.addFlash(sess, flash{Kind: "error", Title: "上传失败", Message: "无法解析上传内容（可能超过 100 MiB 限制）：" + err.Error()})
		http.Redirect(w, r, "/sftp", http.StatusSeeOther)
		return
	}
	if err := s.checkCSRF(r, sess); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	dir, err := filemgr.CleanRemotePath(r.FormValue("path"))
	if err != nil {
		s.addFlash(sess, flash{Kind: "error", Title: "上传失败", Message: err.Error()})
		http.Redirect(w, r, "/sftp", http.StatusSeeOther)
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		s.addFlash(sess, flash{Kind: "error", Title: "上传失败", Message: "请选择要上传的文件"})
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	defer file.Close()
	if hdr.Size > filemgr.MaxUploadBytes {
		s.addFlash(sess, flash{Kind: "error", Title: "上传失败", Message: "文件超过 100 MiB 上限"})
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	name := path.Base(strings.ReplaceAll(hdr.Filename, "\\", "/"))
	target, err := filemgr.JoinRemote(dir, name)
	if err != nil {
		s.addFlash(sess, flash{Kind: "error", Title: "上传失败", Message: err.Error()})
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	client, err := filemgr.New(conn.Client)
	if err != nil {
		s.flashError(sess, "上传失败", err)
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	defer client.Close()
	written, err := client.Upload(target, io.LimitReader(file, filemgr.MaxUploadBytes+1), r.FormValue("overwrite") == "on")
	if err == nil && written > filemgr.MaxUploadBytes {
		err = errors.New("文件超过 100 MiB 上限")
	}
	if err != nil {
		s.flashError(sess, "上传失败", err)
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	s.record(sess, conn, "sftp.upload", target, "成功（"+strconv.FormatInt(written, 10)+" 字节）")
	s.addFlash(sess, flash{Kind: "success", Title: "上传成功", Message: target + "（" + strconv.FormatInt(written, 10) + " 字节）"})
	http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
}

func (s *Server) handleSFTPDownload(w http.ResponseWriter, r *http.Request) {
	_, conn, ok := s.connFor(w, r)
	if !ok {
		return
	}
	clean, err := filemgr.CleanRemotePath(r.URL.Query().Get("path"))
	if err != nil {
		http.Error(w, "无效路径: "+err.Error(), http.StatusBadRequest)
		return
	}
	client, err := filemgr.New(conn.Client)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer client.Close()
	rc, size, err := client.OpenRead(clean)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	defer rc.Close()
	if cd := mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(clean)}); cd != "" {
		w.Header().Set("Content-Disposition", cd)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if _, err := io.Copy(w, rc); err != nil {
		s.logger.Warn("下载中断", "path", clean, "err", err)
	}
}

func (s *Server) handleSFTPRename(w http.ResponseWriter, r *http.Request) {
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
	oldPath, err := filemgr.CleanRemotePath(r.FormValue("path"))
	if err != nil {
		s.flashError(sess, "重命名失败", err)
		http.Redirect(w, r, "/sftp", http.StatusSeeOther)
		return
	}
	dir := path.Dir(oldPath)
	newPath, err := filemgr.JoinRemote(dir, r.FormValue("name"))
	if err != nil {
		s.flashError(sess, "重命名失败", err)
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	client, err := filemgr.New(conn.Client)
	if err != nil {
		s.flashError(sess, "重命名失败", err)
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	defer client.Close()
	if err := client.Rename(oldPath, newPath, r.FormValue("overwrite") == "on"); err != nil {
		s.flashError(sess, "重命名失败", err)
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	s.record(sess, conn, "sftp.rename", oldPath+" → "+newPath, "成功")
	s.addFlash(sess, flash{Kind: "success", Title: "重命名完成", Message: oldPath + " → " + newPath})
	http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
}

func (s *Server) handleSFTPDelete(w http.ResponseWriter, r *http.Request) {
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
	clean, err := filemgr.CleanRemotePath(r.FormValue("path"))
	if err != nil {
		s.flashError(sess, "删除失败", err)
		http.Redirect(w, r, "/sftp", http.StatusSeeOther)
		return
	}
	dir := path.Dir(clean)
	client, err := filemgr.New(conn.Client)
	if err != nil {
		s.flashError(sess, "删除失败", err)
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	defer client.Close()
	if err := client.Remove(clean, r.FormValue("recursive") == "on"); err != nil {
		s.flashError(sess, "删除失败", err)
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	s.record(sess, conn, "sftp.delete", clean, "成功")
	s.addFlash(sess, flash{Kind: "success", Title: "删除完成", Message: clean})
	http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
}

func (s *Server) handleSFTPMkdir(w http.ResponseWriter, r *http.Request) {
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
	dir, err := filemgr.CleanRemotePath(r.FormValue("path"))
	if err != nil {
		s.flashError(sess, "新建文件夹失败", err)
		http.Redirect(w, r, "/sftp", http.StatusSeeOther)
		return
	}
	target, err := filemgr.JoinRemote(dir, r.FormValue("name"))
	if err != nil {
		s.flashError(sess, "新建文件夹失败", err)
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	client, err := filemgr.New(conn.Client)
	if err != nil {
		s.flashError(sess, "新建文件夹失败", err)
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	defer client.Close()
	if err := client.Mkdir(target); err != nil {
		s.flashError(sess, "新建文件夹失败", err)
		http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
		return
	}
	s.record(sess, conn, "sftp.mkdir", target, "成功")
	s.addFlash(sess, flash{Kind: "success", Title: "文件夹已创建", Message: target})
	http.Redirect(w, r, sftpPathRedirect(dir), http.StatusSeeOther)
}

func (s *Server) handleSFTPSave(w http.ResponseWriter, r *http.Request) {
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
	clean, err := filemgr.CleanRemotePath(r.FormValue("path"))
	if err != nil {
		s.flashError(sess, "保存失败", err)
		http.Redirect(w, r, "/sftp", http.StatusSeeOther)
		return
	}
	content := []byte(r.FormValue("content"))
	client, err := filemgr.New(conn.Client)
	if err != nil {
		s.flashError(sess, "保存失败", err)
		http.Redirect(w, r, "/sftp/view?path="+url.QueryEscape(clean), http.StatusSeeOther)
		return
	}
	defer client.Close()
	if err := client.SaveText(clean, content); err != nil {
		s.flashError(sess, "保存失败", err)
		http.Redirect(w, r, "/sftp/view?path="+url.QueryEscape(clean), http.StatusSeeOther)
		return
	}
	s.record(sess, conn, "sftp.save", clean, "成功（"+strconv.Itoa(len(content))+" 字节）")
	s.addFlash(sess, flash{Kind: "success", Title: "保存成功", Message: clean + "（" + strconv.Itoa(len(content)) + " 字节）"})
	http.Redirect(w, r, "/sftp/view?path="+url.QueryEscape(clean), http.StatusSeeOther)
}
