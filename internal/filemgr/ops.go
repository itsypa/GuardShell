package filemgr

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

// ErrExists 表示目标路径已存在且未允许覆盖。
var ErrExists = errors.New("目标已存在")

const (
	// MaxUploadBytes 是单次上传的大小上限。
	MaxUploadBytes = 100 << 20
	// MaxEditBytes 是界面在线编辑文本文件的大小上限。
	MaxEditBytes = 256 << 10
)

// CleanRemotePath 规范化远端绝对路径。
func CleanRemotePath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("路径不能为空")
	}
	if strings.ContainsRune(p, 0) {
		return "", errors.New("路径包含非法字符")
	}
	if !strings.HasPrefix(p, "/") {
		// 兼容 Windows 服务端的盘符绝对路径（如 C:/tmp/file）。
		isDrive := len(p) >= 3 && p[1] == ':' &&
			((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
			(p[2] == '/' || p[2] == '\\')
		if !isDrive {
			return "", errors.New("请输入以 / 开头的绝对路径")
		}
		p = strings.ReplaceAll(p, "\\", "/")
	}
	return path.Clean(p), nil
}

// JoinRemote 把名称拼接到远端目录，名称必须是单个路径段。
func JoinRemote(dir, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return "", errors.New("名称不能为空，且不能包含 /")
	}
	cleanDir, err := CleanRemotePath(dir)
	if err != nil {
		return "", err
	}
	return path.Join(cleanDir, name), nil
}

// OpenRead 打开远端文件用于流式下载。
func (c *Client) OpenRead(p string) (io.ReadCloser, int64, error) {
	clean, err := CleanRemotePath(p)
	if err != nil {
		return nil, 0, err
	}
	info, err := c.sftp.Stat(clean)
	if err != nil {
		return nil, 0, fmt.Errorf("读取远端文件信息 %s 失败: %w", clean, err)
	}
	if info.IsDir() {
		return nil, 0, errors.New("目标是目录，不能下载")
	}
	f, err := c.sftp.Open(clean)
	if err != nil {
		return nil, 0, fmt.Errorf("打开远端文件 %s 失败: %w", clean, err)
	}
	return f, info.Size(), nil
}

// Upload 把 r 的内容写入远端路径；先写临时文件再重命名，避免中断留下半截文件。
// replaceRemote 用临时文件替换目标文件。优先 posix-rename，服务端不支持时
// 退化为「删除目标再重命名」（Windows OpenSSH 的 rename 不允许覆盖）。
func (c *Client) replaceRemote(tmp, dest string) error {
	if err := c.sftp.PosixRename(tmp, dest); err == nil {
		return nil
	}
	if _, err := c.sftp.Lstat(dest); err == nil {
		if err := c.sftp.Remove(dest); err != nil {
			return err
		}
	}
	return c.sftp.Rename(tmp, dest)
}

func (c *Client) Upload(p string, r io.Reader, overwrite bool) (int64, error) {
	clean, err := CleanRemotePath(p)
	if err != nil {
		return 0, err
	}
	var mode os.FileMode = 0o644
	if info, statErr := c.sftp.Lstat(clean); statErr == nil {
		if info.IsDir() {
			return 0, errors.New("目标是目录，不能上传覆盖")
		}
		if !overwrite {
			return 0, ErrExists
		}
		mode = info.Mode().Perm()
	}
	tmp := path.Join(path.Dir(clean), "."+path.Base(clean)+".upload-"+strconv.FormatInt(time.Now().UnixNano(), 10))
	f, err := c.sftp.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return 0, fmt.Errorf("创建远端临时文件失败: %w", err)
	}
	n, copyErr := io.Copy(f, r)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = c.sftp.Remove(tmp)
		if copyErr != nil {
			return n, fmt.Errorf("上传失败: %w", copyErr)
		}
		return n, fmt.Errorf("关闭远端临时文件失败: %w", closeErr)
	}
	_ = c.sftp.Chmod(tmp, mode)
	if err := c.replaceRemote(tmp, clean); err != nil {
		_ = c.sftp.Remove(tmp)
		return n, fmt.Errorf("保存远端文件 %s 失败: %w", clean, err)
	}
	return n, nil
}

// Rename 重命名/移动远端路径。
func (c *Client) Rename(oldPath, newPath string, overwrite bool) error {
	oldClean, err := CleanRemotePath(oldPath)
	if err != nil {
		return err
	}
	newClean, err := CleanRemotePath(newPath)
	if err != nil {
		return err
	}
	if oldClean == newClean {
		return nil
	}
	if _, err := c.sftp.Lstat(oldClean); err != nil {
		return fmt.Errorf("读取远端路径 %s 失败: %w", oldClean, err)
	}
	if info, err := c.sftp.Lstat(newClean); err == nil {
		if info.IsDir() {
			return errors.New("目标位置已存在同名目录")
		}
		if !overwrite {
			return ErrExists
		}
		if err := c.sftp.Remove(newClean); err != nil {
			return fmt.Errorf("删除已存在的目标失败: %w", err)
		}
	}
	if err := c.sftp.Rename(oldClean, newClean); err != nil {
		return fmt.Errorf("重命名 %s 失败: %w", oldClean, err)
	}
	return nil
}

// Mkdir 创建单个远端目录。
func (c *Client) Mkdir(p string) error {
	clean, err := CleanRemotePath(p)
	if err != nil {
		return err
	}
	if _, err := c.sftp.Lstat(clean); err == nil {
		return ErrExists
	}
	if err := c.sftp.Mkdir(clean); err != nil {
		return fmt.Errorf("创建远端目录 %s 失败: %w", clean, err)
	}
	return nil
}

// Remove 删除远端文件；目录需显式 recursive 才会递归删除。
func (c *Client) Remove(p string, recursive bool) error {
	clean, err := CleanRemotePath(p)
	if err != nil {
		return err
	}
	if clean == "/" {
		return errors.New("拒绝删除根目录")
	}
	info, err := c.sftp.Lstat(clean)
	if err != nil {
		return fmt.Errorf("读取远端路径 %s 失败: %w", clean, err)
	}
	if info.IsDir() {
		if !recursive {
			if err := c.sftp.RemoveDirectory(clean); err != nil {
				return fmt.Errorf("删除远端目录 %s 失败（目录必须为空）: %w", clean, err)
			}
			return nil
		}
		entries, err := c.sftp.ReadDir(clean)
		if err != nil {
			return fmt.Errorf("读取远端目录 %s 失败: %w", clean, err)
		}
		for _, entry := range entries {
			child := path.Join(clean, entry.Name())
			if entry.IsDir() {
				if err := c.Remove(child, true); err != nil {
					return err
				}
				continue
			}
			if err := c.sftp.Remove(child); err != nil {
				return fmt.Errorf("删除 %s 失败: %w", child, err)
			}
		}
		if err := c.sftp.RemoveDirectory(clean); err != nil {
			return fmt.Errorf("删除远端目录 %s 失败: %w", clean, err)
		}
		return nil
	}
	if err := c.sftp.Remove(clean); err != nil {
		return fmt.Errorf("删除远端文件 %s 失败: %w", clean, err)
	}
	return nil
}

// SaveText 在线保存文本文件；先写临时文件再替换，保留原权限。
func (c *Client) SaveText(p string, data []byte) error {
	if len(data) > MaxEditBytes {
		return fmt.Errorf("内容超过 %d 字节限制", MaxEditBytes)
	}
	if strings.ContainsRune(string(data), 0) {
		return errors.New("内容包含 NUL 字节，拒绝保存")
	}
	clean, err := CleanRemotePath(p)
	if err != nil {
		return err
	}
	info, err := c.sftp.Lstat(clean)
	if err != nil {
		return fmt.Errorf("读取远端文件 %s 失败: %w", clean, err)
	}
	if info.IsDir() {
		return errors.New("目标是目录，不能保存")
	}
	tmp := path.Join(path.Dir(clean), "."+path.Base(clean)+".save-"+strconv.FormatInt(time.Now().UnixNano(), 10))
	f, err := c.sftp.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %w", err)
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = c.sftp.Remove(tmp)
		if writeErr != nil {
			return fmt.Errorf("写入失败: %w", writeErr)
		}
		return fmt.Errorf("关闭临时文件失败: %w", closeErr)
	}
	_ = c.sftp.Chmod(tmp, info.Mode().Perm())
	if err := c.replaceRemote(tmp, clean); err != nil {
		_ = c.sftp.Remove(tmp)
		return fmt.Errorf("保存 %s 失败: %w", clean, err)
	}
	return nil
}
