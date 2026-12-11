//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
)

// desktopWindow 在其他平台上不可用，仅保留类型以统一调用方代码。
type desktopWindow struct{}

func newDesktopWindow(string) (*desktopWindow, error) {
	return nil, errors.New("当前平台不支持内置桌面窗口")
}

func (w *desktopWindow) Run()       {}
func (w *desktopWindow) Terminate() {}
func (w *desktopWindow) Destroy()   {}

// showFatal 在没有桌面消息框的平台上输出到标准错误。
func showFatal(title, message string) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", title, message)
}
