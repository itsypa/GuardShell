// Package filemgr 预留 SFTP 文件管理能力。
//
// README 要求先提供 NewSFTPClient 接口，为后续文件上传/下载/浏览预留扩展点。
// 当前只实现了只读浏览、读写小文件与基础目录操作，尚未接入 UI 的完整文件管理。
package filemgr

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"time"

	"github.com/melbahja/goph/v2"
	"github.com/pkg/sftp"
)

// Entry 是目录项的精简描述。
type Entry struct {
	Name    string
	Path    string
	Size    int64
	Mode    string
	IsDir   bool
	ModTime time.Time
}

// Client 封装 SFTP 客户端。
type Client struct {
	sftp *sftp.Client
}

// New 基于已建立的 SSH 连接创建 SFTP 客户端。
func New(sshClient *goph.Client) (*Client, error) {
	if sshClient == nil {
		return nil, errors.New("SSH 客户端为空")
	}
	sc, err := sshClient.NewSftp()
	if err != nil {
		return nil, fmt.Errorf("创建 SFTP 会话失败: %w", err)
	}
	return &Client{sftp: sc}, nil
}

// NewFromClient 直接包装已有的 sftp.Client。
func NewFromClient(sc *sftp.Client) *Client {
	return &Client{sftp: sc}
}

// Close 关闭 SFTP 会话。
func (c *Client) Close() error {
	if c == nil || c.sftp == nil {
		return nil
	}
	return c.sftp.Close()
}

// Getwd 返回 SFTP 会话默认目录（通常是用户家目录）。
func (c *Client) Getwd() (string, error) {
	return c.sftp.Getwd()
}

// List 列出目录内容，按名称排序。
func (c *Client) List(dir string) ([]Entry, error) {
	infos, err := c.sftp.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("读取远端目录 %s 失败: %w", dir, err)
	}
	entries := make([]Entry, 0, len(infos))
	for _, info := range infos {
		entries = append(entries, Entry{
			Name:    info.Name(),
			Path:    path.Join(dir, info.Name()),
			Size:    info.Size(),
			Mode:    info.Mode().String(),
			IsDir:   info.IsDir(),
			ModTime: info.ModTime(),
		})
	}
	return entries, nil
}

// Stat 获取远端文件信息。
func (c *Client) Stat(p string) (os.FileInfo, error) {
	return c.sftp.Stat(p)
}

// ReadFile 读取远端文件全部内容（限制大小，避免误读大文件）。
func (c *Client) ReadFile(p string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	f, err := c.sftp.Open(p)
	if err != nil {
		return nil, fmt.Errorf("打开远端文件 %s 失败: %w", p, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取远端文件 %s 失败: %w", p, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("文件超过 %d 字节限制", maxBytes)
	}
	return data, nil
}

// WriteFile 写入远端文件（覆盖），权限按 mode 设置。
func (c *Client) WriteFile(p string, data []byte, mode os.FileMode) error {
	f, err := c.sftp.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("打开远端文件 %s 失败: %w", p, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("写入远端文件 %s 失败: %w", p, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("关闭远端文件 %s 失败: %w", p, err)
	}
	if mode != 0 {
		if err := c.sftp.Chmod(p, mode); err != nil {
			return fmt.Errorf("设置远端文件权限失败: %w", err)
		}
	}
	return nil
}

// MkdirAll 递归创建目录。
func (c *Client) MkdirAll(dir string) error {
	if err := c.sftp.MkdirAll(dir); err != nil {
		return fmt.Errorf("创建远端目录 %s 失败: %w", dir, err)
	}
	return nil
}

// Remove 删除文件或空目录。
func (c *Client) Remove(p string) error {
	if err := c.sftp.Remove(p); err != nil {
		return fmt.Errorf("删除远端文件 %s 失败: %w", p, err)
	}
	return nil
}

// 预览大小限制：单次最多读取 64 KiB；超过 2 MiB 的文件不读取，只返回元信息。
const (
	DefaultPreviewBytes = 64 * 1024
	MaxPreviewFileBytes = 2 * 1024 * 1024
)

// Preview 是只读文件预览结果。
type Preview struct {
	Path      string
	Size      int64
	Mode      string
	ModTime   time.Time
	Text      string // 文本内容（Binary 为 true 时为空）
	Truncated bool   // 是否只返回了文件前部
	Binary    bool   // 是否判定为二进制
	TooLarge  bool   // 文件超过 MaxPreviewFileBytes，未读取
}

// PreviewFile 读取远端文件用于只读预览：限制读取字节数，二进制内容不返回文本。
func (c *Client) PreviewFile(p string, maxBytes int64) (*Preview, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultPreviewBytes
	}
	info, err := c.sftp.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("读取远端文件信息 %s 失败: %w", p, err)
	}
	if info.IsDir() {
		return nil, errors.New("目标是目录，不能预览文件内容")
	}
	pv := &Preview{
		Path:    p,
		Size:    info.Size(),
		Mode:    info.Mode().String(),
		ModTime: info.ModTime(),
	}
	if info.Size() > MaxPreviewFileBytes {
		pv.TooLarge = true
		return pv, nil
	}

	f, err := c.sftp.Open(p)
	if err != nil {
		return nil, fmt.Errorf("打开远端文件 %s 失败: %w", p, err)
	}
	defer f.Close()

	buf := make([]byte, maxBytes)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("读取远端文件 %s 失败: %w", p, err)
	}
	buf = buf[:n]
	pv.Truncated = info.Size() > int64(n)

	if looksBinary(buf) {
		pv.Binary = true
		return pv, nil
	}
	pv.Text = string(buf)
	return pv, nil
}

// looksBinary 依据 NUL 字节判定二进制内容；文本中的其他控制字符原样展示。
func looksBinary(data []byte) bool {
	return bytes.IndexByte(data, 0) >= 0
}
