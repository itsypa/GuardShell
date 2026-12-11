package sshconn

import (
	"errors"
	"fmt"

	"github.com/melbahja/goph/v2"
	"github.com/pkg/sftp"
)

// NewSFTPClient 从已有 SSH 连接创建 SFTP 客户端（预留接口）。
//
// 复用同一条 SSH 连接，不需要额外认证，也不会额外监听端口。
func NewSFTPClient(sshClient *goph.Client) (*sftp.Client, error) {
	if sshClient == nil {
		return nil, errors.New("SSH 客户端为空")
	}
	client, err := sshClient.NewSftp()
	if err != nil {
		return nil, fmt.Errorf("创建 SFTP 会话失败: %w", err)
	}
	return client, nil
}

// NewSFTP 是 Connection 上的便捷方法。
func (c *Connection) NewSFTP() (*sftp.Client, error) {
	if c == nil {
		return nil, errors.New("连接为空")
	}
	return NewSFTPClient(c.Client)
}
