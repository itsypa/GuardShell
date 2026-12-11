// GuardShell 是一个本地运行的 SSH 安全运维桌面应用。
//
// 它使用 Fyne 自绘原生窗口（不依赖 WebView/浏览器）作为界面，通过 SSH 管理远端服务器的
// sshd 配置、Fail2ban 和防火墙规则；所有凭据只保存在本机内存中，
// 所有修改都会备份并支持回滚。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"ssh-security-panel/internal/sshconn"
	"ssh-security-panel/ui"
)

// version 由构建参数注入：-ldflags "-X main.version=1.2.3"。
var version = "1.0.0"

func main() {
	var (
		addr            = flag.String("addr", "127.0.0.1:8787", "HTTP 监听地址")
		knownHosts      = flag.String("known-hosts", "", "known_hosts 路径（默认 ~/.ssh/known_hosts）")
		profilesPath    = flag.String("profiles", "", "连接配置保存路径（默认用户配置目录）")
		auditPath       = flag.String("audit", "", "审计日志路径（默认用户配置目录）")
		operationTimout = flag.Duration("timeout", 30*time.Second, "单条远端命令超时时间")
		idleTimeout     = flag.Duration("idle-timeout", 12*time.Hour, "缓存 SSH 连接的空闲回收时间")
		noBrowser       = flag.Bool("no-browser", false, "仅启动本地服务，不打开桌面窗口或浏览器")
		desktopMode     = flag.Bool("desktop", true, "使用 Fyne 自绘桌面窗口；关闭后改用默认浏览器")
		allowRemote     = flag.Bool("allow-remote", false, "允许监听非回环地址（不推荐）")
		showVersion     = flag.Bool("version", false, "打印版本并退出")
	)
	flag.Parse()

	if *showVersion {
		fmt.Println("GuardShell " + version)
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	opts := ui.Options{
		Addr:             *addr,
		KnownHostsPath:   *knownHosts,
		OperationTimeout: *operationTimout,
		IdleTimeout:      *idleTimeout,
		AllowRemote:      *allowRemote,
		ProfilesPath:     *profilesPath,
		AuditPath:        *auditPath,
		Version:          version,
	}
	if err := run(opts, *noBrowser, *desktopMode, logger); err != nil {
		logger.Error("GuardShell 退出", "err", err)
		os.Exit(1)
	}
}

// runDesktopFn 由启用 CGO 的构建注入，用于打开 Fyne 自绘桌面窗口。
var runDesktopFn func(ui.Options, *slog.Logger) error

func run(opts ui.Options, headless, desktopMode bool, logger *slog.Logger) error {
	if desktopMode && !headless {
		if runDesktopFn == nil {
			return errors.New("当前构建未启用 CGO，无法打开桌面窗口；请使用 -desktop=false 的 Web 模式")
		}
		return runDesktopFn(opts, logger)
	}
	lis, err := net.Listen("tcp", opts.Addr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", opts.Addr, err)
	}

	if !opts.AllowRemote && !isLoopbackAddr(lis.Addr()) {
		_ = lis.Close()
		return errors.New("拒绝监听非回环地址；如确需远程访问，请加 -allow-remote（并自行配置 TLS/反向代理与访问控制）")
	}

	if opts.KnownHostsPath == "" {
		opts.KnownHostsPath = sshconn.DefaultKnownHostsPath()
	}
	if dir := filepathDir(opts.KnownHostsPath); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("创建 known_hosts 目录失败: %w", err)
		}
	}

	srv, err := ui.New(opts, logger)
	if err != nil {
		_ = lis.Close()
		return err
	}
	defer srv.Close()

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          nil,
	}

	// 后台定期回收空闲连接。
	stopReaper := make(chan struct{})
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if n := srv.ReapIdle(); n > 0 {
					logger.Info("回收空闲 SSH 连接", "count", n)
				}
			case <-stopReaper:
				return
			}
		}
	}()
	defer close(stopReaper)

	errCh := make(chan error, 1)
	go func() {
		logger.Info("GuardShell 已启动", "version", version, "addr", "http://"+lis.Addr().String(), "known_hosts", opts.KnownHostsPath)
		if err := httpSrv.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	baseURL := "http://" + lis.Addr().String()
	waitHTTPReady(baseURL, 5*time.Second)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go openBrowser(baseURL)
	select {
	case <-ctx.Done():
		logger.Info("收到退出信号，正在关闭…")
	case err := <-errCh:
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("HTTP 关闭超时", "err", err)
		_ = httpSrv.Close()
	}
	return nil
}

// isLoopbackAddr 判断监听地址是否为回环地址。
func isLoopbackAddr(addr net.Addr) bool {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return strings.EqualFold(host, "localhost")
	}
	return ip.IsLoopback()
}

// filepathDir 返回路径的目录部分（避免直接依赖 filepath 包名混淆）。
func filepathDir(p string) string {
	if p == "" {
		return ""
	}
	if i := strings.LastIndexAny(p, `/\`); i > 0 {
		return p[:i]
	}
	return ""
}

// waitHTTPReady 等待本地服务就绪，避免浏览器先于 HTTP 服务打开而显示连接错误。
func waitHTTPReady(url string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 500 * time.Millisecond}
	for time.Now().Before(deadline) {
		resp, err := client.Get(url + "/favicon.ico")
		if err == nil {
			_ = resp.Body.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// openBrowser 尽最大努力打开系统默认浏览器；失败不影响服务运行。
func openBrowser(url string) {
	time.Sleep(300 * time.Millisecond)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		slog.Debug("打开浏览器失败，请手动访问", "url", url, "err", err)
		return
	}
	go func() { _ = cmd.Wait() }()
}
