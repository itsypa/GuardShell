//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	webview "github.com/jchv/go-webview2"
)

var (
	user32       = syscall.NewLazyDLL("user32.dll")
	procMessageB = user32.NewProc("MessageBoxW")
)

// desktopWindow 是对 WebView2 窗口的最小封装。Windows UI 必须在创建它的
// 同一个 OS 线程上运行消息循环，因此 newDesktopWindow 会锁定当前线程。
type desktopWindow struct {
	view webview.WebView
}

// newDesktopWindow 创建原生 WebView2 窗口并加载本地面板地址。
func newDesktopWindow(url string) (win *desktopWindow, err error) {
	defer func() {
		if r := recover(); r != nil {
			win, err = nil, fmt.Errorf("WebView2 初始化失败: %v", r)
		}
	}()

	dataDir, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("获取用户配置目录失败: %w", err)
	}
	dataDir = filepath.Join(dataDir, "guardshell", "webview2")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建 WebView2 数据目录失败: %w", err)
	}

	// 锁定主线程：WebView2/COM 的窗口与消息循环必须固定在同一个线程。
	runtime.LockOSThread()

	view := webview.NewWithOptions(webview.WebViewOptions{
		Debug:     false,
		DataPath:  dataDir,
		AutoFocus: true,
		WindowOptions: webview.WindowOptions{
			Title:  "GuardShell",
			Width:  1320,
			Height: 860,
			Center: true,
		},
	})
	if view == nil {
		return nil, fmt.Errorf("无法创建 WebView2 窗口，请确认已安装 Microsoft Edge WebView2 运行时")
	}
	view.SetTitle("GuardShell")
	view.Navigate(url)
	return &desktopWindow{view: view}, nil
}

// Run 在当前 OS 线程上运行窗口消息循环，直到窗口关闭或 Terminate 被调用。
func (w *desktopWindow) Run() { w.view.Run() }

// Terminate 可从任意后台线程安全调用，用于响应 Ctrl+C/退出信号。
func (w *desktopWindow) Terminate() { w.view.Terminate() }

// Destroy 释放窗口资源。
func (w *desktopWindow) Destroy() { w.view.Destroy() }

// showFatal 在桌面模式下用系统消息框提示启动错误（没有控制台窗口可见）。
func showFatal(title, message string) {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(message)
	_, _, _ = procMessageB.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x10)
}
