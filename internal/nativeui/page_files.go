package nativeui

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"ssh-security-panel/internal/filemgr"
)

type filesPage struct {
	app       *App
	path      string
	loaded    bool
	pathEntry *widget.Entry
	rows      *fyne.Container
	info      *widget.Label
}

func newFilesPage(a *App) *filesPage {
	p := &filesPage{app: a, path: "/"}
	p.pathEntry = widget.NewEntry()
	p.pathEntry.OnSubmitted = func(v string) { p.navigate(v) }
	p.rows = container.NewVBox()
	p.info = widget.NewLabel("")
	return p
}

func (p *filesPage) view() fyne.CanvasObject {
	head := container.NewVBox(
		heading("文件管理"),
		hint("通过 SFTP 浏览、上传、下载、预览与编辑远端文件。写操作均先写临时文件再原子替换。"),
	)
	toolbar := container.NewBorder(nil, nil, nil,
		container.NewHBox(
			widget.NewButton("打开", func() { p.navigate(p.pathEntry.Text) }),
			widget.NewButton("上级", p.up),
			widget.NewButton("刷新", func() { p.list(p.path) }),
			widget.NewButton("新建目录", p.mkdir),
			widget.NewButton("上传", p.upload),
		), p.pathEntry)
	return container.NewVBox(head,
		card("路径", toolbar),
		card("目录内容", container.NewVBox(p.info, p.rows)),
	)
}

func (p *filesPage) refresh() {
	if p.app.conn == nil {
		return
	}
	if !p.loaded {
		p.loaded = true
		sc, err := p.app.conn.NewSFTP()
		if err != nil {
			p.app.showError(err)
			return
		}
		c := filemgr.NewFromClient(sc)
		defer c.Close()
		if wd, err := c.Getwd(); err == nil && wd != "" {
			p.path = wd
		}
	}
	p.pathEntry.SetText(p.path)
	p.list(p.path)
}

func (p *filesPage) up() {
	idx := strings.LastIndex(strings.TrimSuffix(p.path, "/"), "/")
	if idx <= 0 {
		p.navigate("/")
		return
	}
	p.navigate(p.path[:idx])
}

func (p *filesPage) navigate(raw string) {
	clean, err := filemgr.CleanRemotePath(raw)
	if err != nil {
		p.app.showError(err)
		return
	}
	p.path = clean
	p.pathEntry.SetText(clean)
	p.list(clean)
}

func (p *filesPage) client() (*filemgr.Client, error) {
	sc, err := p.app.conn.NewSFTP()
	if err != nil {
		return nil, err
	}
	return filemgr.NewFromClient(sc), nil
}

func (p *filesPage) list(dir string) {
	if p.app.conn == nil {
		return
	}
	p.info.SetText("加载中…")
	dirCopy := dir
	go func() {
		c, err := p.client()
		if err != nil {
			fyne.Do(func() { p.info.SetText(""); p.app.showError(err) })
			return
		}
		defer c.Close()
		entries, err := c.List(dirCopy)
		fyne.Do(func() {
			if err != nil {
				p.info.SetText("")
				p.app.showError(err)
				return
			}
			sort.Slice(entries, func(i, j int) bool {
				if entries[i].IsDir != entries[j].IsDir {
					return entries[i].IsDir
				}
				return entries[i].Name < entries[j].Name
			})
			p.render(entries)
		})
	}()
}

func (p *filesPage) render(entries []filemgr.Entry) {
	p.rows.RemoveAll()
	if len(entries) == 0 {
		p.info.SetText("目录为空")
		return
	}
	p.info.SetText(fmt.Sprintf("共 %d 项", len(entries)))
	for _, e := range entries {
		e := e
		kind := "文件"
		if e.IsDir {
			kind = "目录"
		}
		name := widget.NewButton(kind+"  "+e.Name, func() { p.open(e) })
		name.Alignment = widget.ButtonAlignLeading
		meta := widget.NewLabel(fmt.Sprintf("%s  %s  %s", humanSize(e.Size), e.Mode, e.ModTime.Format("2006-01-02 15:04")))
		meta.TextStyle = fyne.TextStyle{Monospace: true}
		meta.Importance = widget.LowImportance
		center := container.NewVBox(name, meta)

		dl := widget.NewButton("下载", func() { p.download(e) })
		ren := widget.NewButton("重命名", func() { p.rename(e) })
		del := widget.NewButton("删除", func() { p.remove(e) })
		if e.IsDir {
			dl.Disable()
			dl.Hide()
		}
		actions := container.NewHBox(dl, ren, del)
		p.rows.Add(container.NewBorder(nil, nil, nil, actions, center))
		p.rows.Add(widget.NewSeparator())
	}
	p.rows.Refresh()
}

func (p *filesPage) open(e filemgr.Entry) {
	if e.IsDir {
		p.navigate(e.Path)
		return
	}
	p.preview(e)
}

func (p *filesPage) preview(e filemgr.Entry) {
	go func() {
		c, err := p.client()
		if err != nil {
			fyne.Do(func() { p.app.showError(err) })
			return
		}
		defer c.Close()
		prev, err := c.PreviewFile(e.Path, filemgr.DefaultPreviewBytes)
		fyne.Do(func() {
			if err != nil {
				p.app.showError(err)
				return
			}
			p.showPreview(prev)
		})
	}()
}

func (p *filesPage) showPreview(prev *filemgr.Preview) {
	if prev.Binary || prev.TooLarge {
		msg := "该文件无法在线编辑。"
		if prev.Binary {
			msg = "检测为二进制文件，无法在线编辑/预览文本。"
		}
		if prev.TooLarge {
			msg += fmt.Sprintf(" 文件大小 %s 超过在线编辑上限 %s。", humanSize(prev.Size), humanSize(filemgr.MaxEditBytes))
		}
		dialog.ShowInformation("无法预览", msg, p.app.win)
		return
	}
	entry := widget.NewMultiLineEntry()
	entry.SetText(prev.Text)
	entry.Wrapping = fyne.TextWrapBreak
	scroll := container.NewVScroll(entry)
	scroll.SetMinSize(fyne.NewSize(760, 420))
	info := fmt.Sprintf("%s  %s  %s", prev.Path, humanSize(prev.Size), prev.Mode)
	if prev.Truncated {
		info += fmt.Sprintf("（仅加载前 %s，保存会覆盖完整文件，请谨慎）", humanSize(filemgr.DefaultPreviewBytes))
	}
	content := container.NewBorder(widget.NewLabel(info), nil, nil, nil, scroll)
	d := dialog.NewCustomConfirm("编辑文件", "保存修改", "关闭", content, func(ok bool) {
		if !ok {
			return
		}
		text := entry.Text
		p.app.setStatus("保存 " + prev.Path + "…")
		go func() {
			c, err := p.client()
			if err == nil {
				defer c.Close()
				err = c.SaveText(prev.Path, []byte(text))
			}
			fyne.Do(func() {
				p.app.status.SetText("")
				if err != nil {
					p.app.showError(err)
					return
				}
				p.app.audit.Add("sftp.save", prev.Path, "", "ok")
				dialog.ShowInformation("已保存", "文件已保存："+prev.Path, p.app.win)
				p.list(p.path)
			})
		}()
	}, p.app.win)
	d.Resize(fyne.NewSize(880, 620))
	d.Show()
}

func (p *filesPage) upload() {
	if !p.app.requireConn() {
		return
	}
	d := dialog.NewFileOpen(func(r fyne.URIReadCloser, err error) {
		if err != nil || r == nil {
			return
		}
		defer r.Close()
		name := r.URI().Name()
		dest, jerr := filemgr.JoinRemote(p.path, name)
		if jerr != nil {
			p.app.showError(jerr)
			return
		}
		p.app.setStatus("上传 " + name + "…")
		go func() {
			c, err := p.client()
			var n int64
			if err == nil {
				defer c.Close()
				n, err = c.Upload(dest, r, false)
			}
			fyne.Do(func() {
				p.app.status.SetText("")
				if err != nil {
					p.app.showError(err)
					return
				}
				p.app.audit.Add("sftp.upload", dest, "", "ok")
				dialog.ShowInformation("上传完成", fmt.Sprintf("已上传 %s（%s）。", dest, humanSize(n)), p.app.win)
				p.list(p.path)
			})
		}()
	}, p.app.win)
	d.Show()
}

func (p *filesPage) download(e filemgr.Entry) {
	d := dialog.NewFileSave(func(w fyne.URIWriteCloser, err error) {
		if err != nil || w == nil {
			return
		}
		defer w.Close()
		p.app.setStatus("下载 " + e.Name + "…")
		go func() {
			c, cerr := p.client()
			var n int64
			if cerr == nil {
				defer c.Close()
				rc, _, oerr := c.OpenRead(e.Path)
				if oerr != nil {
					cerr = oerr
				} else {
					defer rc.Close()
					n, cerr = io.Copy(w, rc)
				}
			}
			fyne.Do(func() {
				p.app.status.SetText("")
				if cerr != nil {
					p.app.showError(cerr)
					return
				}
				p.app.audit.Add("sftp.download", e.Path, "", "ok")
				dialog.ShowInformation("下载完成", fmt.Sprintf("已下载（%s）。", humanSize(n)), p.app.win)
			})
		}()
	}, p.app.win)
	d.SetFileName(e.Name)
	d.Show()
}

func (p *filesPage) rename(e filemgr.Entry) {
	if !p.app.requireConn() {
		return
	}
	p.app.promptString("重命名", "新名称", e.Name, "确定", func(newName string) {
		if strings.ContainsAny(newName, "/\x00") {
			dialog.ShowError(fmt.Errorf("文件名不能包含 /"), p.app.win)
			return
		}
		dest, err := filemgr.JoinRemote(p.path, newName)
		if err != nil {
			p.app.showError(err)
			return
		}
		p.app.setStatus("重命名…")
		go func() {
			c, err := p.client()
			if err == nil {
				defer c.Close()
				err = c.Rename(e.Path, dest, false)
			}
			fyne.Do(func() {
				p.app.status.SetText("")
				if err != nil {
					p.app.showError(err)
					return
				}
				p.app.audit.Add("sftp.rename", e.Path+" -> "+dest, "", "ok")
				p.list(p.path)
			})
		}()
	})
}

func (p *filesPage) mkdir() {
	if !p.app.requireConn() {
		return
	}
	p.app.promptString("新建目录", "目录名称", "", "创建", func(name string) {
		if strings.ContainsAny(name, "/\x00") {
			dialog.ShowError(fmt.Errorf("目录名不能包含 /"), p.app.win)
			return
		}
		dest, err := filemgr.JoinRemote(p.path, name)
		if err != nil {
			p.app.showError(err)
			return
		}
		p.app.setStatus("创建目录…")
		go func() {
			c, err := p.client()
			if err == nil {
				defer c.Close()
				err = c.Mkdir(dest)
			}
			fyne.Do(func() {
				p.app.status.SetText("")
				if err != nil {
					p.app.showError(err)
					return
				}
				p.app.audit.Add("sftp.mkdir", dest, "", "ok")
				p.list(p.path)
			})
		}()
	})
}

func (p *filesPage) remove(e filemgr.Entry) {
	recursive := widget.NewCheck("递归删除目录及其内容", nil)
	if !e.IsDir {
		recursive.Hide()
	}
	content := container.NewVBox(
		widget.NewLabel("确认删除 "+e.Name+"？删除后不可恢复。"),
		recursive,
	)
	dialog.NewCustomConfirm("删除", "删除", "取消", content, func(ok bool) {
		if !ok {
			return
		}
		p.app.setStatus("删除 " + e.Name + "…")
		go func() {
			c, err := p.client()
			if err == nil {
				defer c.Close()
				err = c.Remove(e.Path, recursive.Checked)
			}
			fyne.Do(func() {
				p.app.status.SetText("")
				if err != nil {
					p.app.showError(err)
					return
				}
				p.app.audit.Add("sftp.remove", e.Path, "", "ok")
				p.list(p.path)
			})
		}()
	}, p.app.win).Show()
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
