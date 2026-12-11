package sshconn

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/melbahja/goph/v2"
	"golang.org/x/crypto/ssh"
)

// ErrTimeout 表示远端命令执行超时。
var ErrTimeout = errors.New("远端命令执行超时")

// Executor 在一条已经建立的 SSH 连接上执行命令。
// 它实现了 security.Runner，方便上层以接口方式测试。
type Executor struct {
	Client  *goph.Client
	Timeout time.Duration
}

// Run 执行一条远端命令，返回 stdout+stderr 合并输出。
// 即使命令以非零状态退出，也会返回已收集的输出。
func (e Executor) Run(cmd string) ([]byte, error) {
	return e.RunWithInput(cmd, nil)
}

// RunWithInput 执行命令并写入 stdin（用于后期扩展，如需要交互式确认的工具）。
func (e Executor) RunWithInput(cmd string, stdin []byte) ([]byte, error) {
	if e.Client == nil {
		return nil, errors.New("SSH 客户端未初始化")
	}
	sess, err := e.Client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("创建 SSH 会话失败: %w", err)
	}
	defer sess.Close()

	var buf bytes.Buffer
	sess.Stdout = &buf
	sess.Stderr = &buf
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}

	if err := sess.Start(cmd); err != nil {
		return buf.Bytes(), fmt.Errorf("启动远端命令失败: %w", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Wait()
	}()

	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err := <-done:
		return buf.Bytes(), err
	case <-timer.C:
		// 尽量优雅地终止，然后关闭会话。Close 会让 Wait 返回。
		_ = sess.Signal(ssh.SIGTERM)
		_ = sess.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		return buf.Bytes(), fmt.Errorf("%w（超过 %s）", ErrTimeout, timeout)
	}
}

// IsTimeout 判断错误是否为远端命令超时。
func IsTimeout(err error) bool {
	return errors.Is(err, ErrTimeout)
}
