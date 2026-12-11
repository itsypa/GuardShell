// Package filemgr 预留 SFTP 文件管理能力。
//
// README 要求先提供 NewSFTPClient 接口，为后续文件上传/下载/浏览预留扩展点。
// 当前只实现了只读浏览、读写小文件与基础目录操作，尚未接入 UI 的完整文件管理。
package filemgr

import (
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
