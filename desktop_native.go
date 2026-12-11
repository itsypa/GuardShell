//go:build cgo

package main

import (
	"fmt"
	"log/slog"
	"os"

	"ssh-security-panel/internal/nativeui"
	"ssh-security-panel/internal/sshconn"
	"ssh-security-panel/ui"
)

func init() {
	runDesktopFn = runDesktop
}

// runDesktop 启动 Fyne 自绘桌面窗口（不监听 HTTP、不使用 WebView）。
func runDesktop(opts ui.Options, logger *slog.Logger) error {
	if opts.KnownHostsPath == "" {
		opts.KnownHostsPath = sshconn.DefaultKnownHostsPath()
	}
	if dir := filepathDir(opts.KnownHostsPath); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("创建 known_hosts 目录失败: %w", err)
		}
	}
	profiles, auditPath := opts.ProfilesPath, opts.AuditPath
	if profiles == "" || auditPath == "" {
		dir, err := ui.DefaultConfigDir()
		if err != nil {
			return err
		}
		sep := string(os.PathSeparator)
		if profiles == "" {
			profiles = dir + sep + "profiles.json"
		}
		if auditPath == "" {
			auditPath = dir + sep + "audit.log"
		}
	}
	logger.Info("GuardShell 桌面窗口启动", "version", version, "known_hosts", opts.KnownHostsPath)
	return nativeui.Run(nativeui.Options{
		KnownHostsPath: opts.KnownHostsPath,
		ProfilesPath:   profiles,
		AuditPath:      auditPath,
		Timeout:        opts.OperationTimeout,
		IdleTimeout:    opts.IdleTimeout,
		Version:        version,
	})
}
