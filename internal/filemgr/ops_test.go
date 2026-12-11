package filemgr

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pkg/sftp"
)

// newPipeClient 在内存管道上启动真实 SFTP 服务端（临时目录作为根），
// 返回连接它的客户端和对应本机根目录。
func newPipeClient(t *testing.T) (*Client, string) {
	t.Helper()
	root := t.TempDir()
	serverConn, clientConn := net.Pipe()
	server, err := sftp.NewServer(serverConn)
	if err != nil {
		t.Fatalf("创建 SFTP 服务端失败: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Close()
		_ = clientConn.Close()
	})
	go func() { _ = server.Serve() }()
	sc, err := sftp.NewClientPipe(clientConn, clientConn)
	if err != nil {
		t.Fatalf("创建 SFTP 客户端失败: %v", err)
	}
	t.Cleanup(func() { _ = sc.Close() })
	return NewFromClient(sc), root
}

func hostPath(root, remote string) string {
	return filepath.ToSlash(filepath.Join(root, strings.TrimPrefix(remote, "/")))
}

func TestCleanRemotePath(t *testing.T) {
	got, err := CleanRemotePath(" /tmp/../etc/passwd ")
	if err != nil || got != "/etc/passwd" {
		t.Fatalf("CleanRemotePath = %q, %v", got, err)
	}
	for _, bad := range []string{"", "etc/passwd", "../x", "a/b", "/tmp/\x00x"} {
		if _, err := CleanRemotePath(bad); err == nil {
			t.Fatalf("非法路径 %q 未被拒绝", bad)
		}
	}
}

func TestJoinRemote(t *testing.T) {
	got, err := JoinRemote("/tmp", "a.txt")
	if err != nil || got != "/tmp/a.txt" {
		t.Fatalf("JoinRemote = %q, %v", got, err)
	}
	for _, bad := range []string{"", ".", "..", "a/b", "a\x00b"} {
		if _, err := JoinRemote("/tmp", bad); err == nil {
			t.Fatalf("非法名称 %q 未被拒绝", bad)
		}
	}
}

func TestFileOperationsRoundTrip(t *testing.T) {
	c, root := newPipeClient(t)
	base := hostPath(root, "sub")
	if err := c.Mkdir(base); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := c.Mkdir(base); !errors.Is(err, ErrExists) {
		t.Fatalf("重复 Mkdir 应返回 ErrExists，得到 %v", err)
	}

	file := hostPath(root, "sub/hello.txt")
	written, err := c.Upload(file, strings.NewReader("hello sftp"), false)
	if err != nil || written != int64(len("hello sftp")) {
		t.Fatalf("Upload = %d, %v", written, err)
	}
	if _, err := c.Upload(file, strings.NewReader("x"), false); !errors.Is(err, ErrExists) {
		t.Fatalf("未覆盖上传应返回 ErrExists，得到 %v", err)
	}
	if _, err := c.Upload(file, strings.NewReader("hello again"), true); err != nil {
		t.Fatalf("覆盖上传失败: %v", err)
	}

	rc, size, err := c.OpenRead(file)
	if err != nil {
		t.Fatalf("OpenRead: %v", err)
	}
	data, readErr := io.ReadAll(rc)
	rc.Close()
	if readErr != nil || string(data) != "hello again" || size != int64(len("hello again")) {
		t.Fatalf("下载内容 = %q size=%d err=%v", data, size, readErr)
	}

	renamed := hostPath(root, "sub/renamed.txt")
	if err := c.Rename(file, renamed, false); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if _, err := c.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("重命名后旧路径仍存在: %v", err)
	}

	if err := c.SaveText(renamed, []byte("edited\ntext\n")); err != nil {
		t.Fatalf("SaveText: %v", err)
	}
	if data, err := c.ReadFile(renamed, 1024); err != nil || string(data) != "edited\ntext\n" {
		t.Fatalf("保存内容 = %q, %v", data, err)
	}
	if err := c.SaveText(renamed, []byte("a\x00b")); err == nil {
		t.Fatal("含 NUL 的内容应被拒绝")
	}
	if err := c.SaveText(renamed, make([]byte, MaxEditBytes+1)); err == nil {
		t.Fatal("超过编辑上限应被拒绝")
	}

	if err := c.Remove(renamed, false); err != nil {
		t.Fatalf("Remove file: %v", err)
	}
	if err := c.MkdirAll(hostPath(root, "sub/d1/d2")); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteFile(hostPath(root, "sub/d1/d2/x.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(base, false); err == nil {
		t.Fatal("非空目录未递归删除时应失败")
	}
	if err := c.Remove(base, true); err != nil {
		t.Fatalf("递归删除失败: %v", err)
	}
	if _, err := os.Stat(base); !os.IsNotExist(err) {
		t.Fatalf("目录仍存在: %v", err)
	}
	if err := c.Remove("/", true); err == nil {
		t.Fatal("删除根目录应被拒绝")
	}
}

func TestPreviewBinaryAndLarge(t *testing.T) {
	c, root := newPipeClient(t)
	if err := c.WriteFile(hostPath(root, "bin.dat"), []byte{'a', 0, 'b'}, 0o600); err != nil {
		t.Fatal(err)
	}
	pv, err := c.PreviewFile(hostPath(root, "bin.dat"), DefaultPreviewBytes)
	if err != nil || !pv.Binary {
		t.Fatalf("二进制识别失败: %+v, %v", pv, err)
	}
	if err := c.WriteFile(hostPath(root, "large.txt"), make([]byte, MaxPreviewFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	pv, err = c.PreviewFile(hostPath(root, "large.txt"), DefaultPreviewBytes)
	if err != nil || !pv.TooLarge {
		t.Fatalf("大文件识别失败: %+v, %v", pv, err)
	}
}

func TestUploadPreservesModeOnOverwrite(t *testing.T) {
	c, root := newPipeClient(t)
	p := hostPath(root, "run.sh")
	if err := c.WriteFile(p, []byte("#!/bin/sh\n"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Upload(p, strings.NewReader("updated"), true); err != nil {
		t.Fatal(err)
	}
	info, err := c.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o750 {
		t.Fatalf("覆盖上传后权限 = %o，期望 750", info.Mode().Perm())
	}
}
