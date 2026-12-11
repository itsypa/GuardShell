package nativeui

import (
	"image/color"
	"os"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

var (
	colBG      = color.NRGBA{R: 0x0b, G: 0x12, B: 0x20, A: 0xff}
	colPanel   = color.NRGBA{R: 0x12, G: 0x1e, B: 0x32, A: 0xff}
	colPanel2  = color.NRGBA{R: 0x0f, G: 0x1a, B: 0x2b, A: 0xff}
	colLine    = color.NRGBA{R: 0x1e, G: 0x29, B: 0x3b, A: 0xff}
	colText    = color.NRGBA{R: 0xe2, G: 0xe8, B: 0xf0, A: 0xff}
	colMuted   = color.NRGBA{R: 0x94, G: 0xa3, B: 0xb8, A: 0xff}
	colAccent  = color.NRGBA{R: 0x38, G: 0xbd, B: 0xf8, A: 0xff}
	colAccent2 = color.NRGBA{R: 0x81, G: 0x8c, B: 0xf8, A: 0xff}
	colDanger  = color.NRGBA{R: 0xf8, G: 0x71, B: 0x71, A: 0xff}
	colOK      = color.NRGBA{R: 0x34, G: 0xd3, B: 0x99, A: 0xff}
	colWarn    = color.NRGBA{R: 0xfb, G: 0xbf, B: 0x24, A: 0xff}
)

var (
	fontOnce sync.Once
	cjkFont  fyne.Resource
)

// loadCJKFont 读取系统黑体（simhei.ttf）以正确显示中文；读取失败时退回内置字体。
func loadCJKFont() fyne.Resource {
	fontOnce.Do(func() {
		for _, p := range []string{`C:\Windows\Fonts\simhei.ttf`, `C:\Windows\Fonts\msyh.ttf`} {
			if b, err := os.ReadFile(p); err == nil {
				cjkFont = fyne.NewStaticResource("guard-shell-cjk.ttf", b)
				return
			}
		}
	})
	return cjkFont
}

type gsTheme struct {
	base fyne.Theme
}

func newTheme() fyne.Theme {
	return &gsTheme{base: theme.DarkTheme()}
}

func (t *gsTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNameBackground:
		return colBG
	case theme.ColorNameOverlayBackground:
		return colPanel
	case theme.ColorNameMenuBackground, theme.ColorNameHeaderBackground:
		return colPanel
	case theme.ColorNameInputBackground:
		return colPanel2
	case theme.ColorNameButton:
		return color.NRGBA{R: 0x1b, G: 0x2a, B: 0x41, A: 0xff}
	case theme.ColorNameDisabledButton:
		return color.NRGBA{R: 0x16, G: 0x22, B: 0x35, A: 0xff}
	case theme.ColorNamePrimary:
		return colAccent
	case theme.ColorNameForeground:
		return colText
	case theme.ColorNamePlaceHolder:
		return colMuted
	case theme.ColorNameDisabled:
		return color.NRGBA{R: 0x64, G: 0x74, B: 0x8b, A: 0xff}
	case theme.ColorNameHyperlink:
		return colAccent
	case theme.ColorNameSelection:
		return color.NRGBA{R: 0x38, G: 0xbd, B: 0xf8, A: 0x40}
	case theme.ColorNameSeparator:
		return colLine
	case theme.ColorNameShadow:
		return color.NRGBA{R: 0x00, G: 0x00, B: 0x00, A: 0x80}
	case theme.ColorNameScrollBar:
		return color.NRGBA{R: 0x47, G: 0x55, B: 0x69, A: 0xcc}
	case theme.ColorNameScrollBarBackground:
		return color.NRGBA{R: 0x0b, G: 0x12, B: 0x20, A: 0x00}
	case theme.ColorNameInputBorder:
		return colLine
	case theme.ColorNameError:
		return colDanger
	case theme.ColorNameSuccess:
		return colOK
	case theme.ColorNameWarning:
		return colWarn
	}
	return t.base.Color(name, variant)
}

func (t *gsTheme) Font(style fyne.TextStyle) fyne.Resource {
	if f := loadCJKFont(); f != nil {
		return f
	}
	return t.base.Font(style)
}

func (t *gsTheme) Icon(name fyne.ThemeIconName) fyne.Resource {
	return t.base.Icon(name)
}

func (t *gsTheme) Size(name fyne.ThemeSizeName) float32 {
	switch name {
	case theme.SizeNameText:
		return 14
	case theme.SizeNamePadding:
		return 8
	case theme.SizeNameInputBorder:
		return 1
	}
	return t.base.Size(name)
}
