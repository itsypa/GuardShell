// Package security 通过 SSH 在远端执行命令，完成 SSH 加固、Fail2ban 与防火墙管理。
//
// 所有函数都依赖 Runner 而不是具体的 *goph.Client，便于单元测试，
// 也避免上层直接拼接 shell 命令。
package security

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Runner 是对远端命令执行能力的最小抽象。
// *goph.Client 以及 sshconn.Executor 都满足该接口。
type Runner interface {
	Run(cmd string) ([]byte, error)
}

// Result 描述一次安全操作的结果，供 UI 展示。
type Result struct {
	Message  string
	Steps    []string
	Warnings []string
	Backup   string
}

// AddStep 追加一条成功执行的步骤说明。
func (r *Result) AddStep(format string, args ...any) {
	r.Steps = append(r.Steps, fmt.Sprintf(format, args...))
}

// AddWarning 追加一条警告。
func (r *Result) AddWarning(format string, args ...any) {
	r.Warnings = append(r.Warnings, fmt.Sprintf(format, args...))
}

// CommandError 表示远端命令失败，保留命令与输出以便排障。
// 注意：命令中永远不应包含密码等敏感信息。
type CommandError struct {
	Command string
	Output  string
	Err     error
}

func (e *CommandError) Error() string {
	cmd := e.Command
	if len(cmd) > 300 {
		cmd = cmd[:300] + "…"
	}
	out := e.Output
	if len(out) > 2000 {
		out = out[:2000] + "…"
	}
	if out == "" {
		return fmt.Sprintf("远端命令失败: %s: %v", cmd, e.Err)
	}
	return fmt.Sprintf("远端命令失败: %s: %v; 输出: %s", cmd, e.Err, out)
}

func (e *CommandError) Unwrap() error { return e.Err }

// SudoError 表示远端 sudo 不可用（通常是没有配置 NOPASSWD）。
type SudoError struct {
	Output string
	Err    error
}

func (e *SudoError) Error() string {
	return "远端 sudo 不可用：GuardShell 需要免密 sudo（NOPASSWD）权限，请在服务器上为当前用户配置 sudoers。原始输出：" + e.Output
}

func (e *SudoError) Unwrap() error { return e.Err }

// IsSudoError 判断错误是否由 sudo 权限问题引起。
func IsSudoError(err error) bool {
	var se *SudoError
	return errors.As(err, &se)
}

type exitCoder interface {
	ExitStatus() int
}

// exitCode 提取远端命令退出码。
func exitCode(err error) (int, bool) {
	if err == nil {
		return 0, true
	}
	var ec exitCoder
	if errors.As(err, &ec) {
		return ec.ExitStatus(), true
	}
	return -1, false
}

// run 执行命令并规范化错误。即使失败也返回合并输出。
func run(r Runner, cmd string) (string, error) {
	out, err := r.Run(cmd)
	text := strings.TrimRight(string(out), " \t\r\n")
	if err != nil {
		if looksLikeSudoFailure(text) {
			return text, &SudoError{Output: firstNonEmpty(text, err.Error()), Err: err}
		}
		return text, &CommandError{Command: cmd, Output: text, Err: err}
	}
	return text, nil
}

// runBool 用于“存在/不存在”这类以退出码 1 表示否定的命令，例如 grep、iptables -C。
func runBool(r Runner, cmd string) (bool, error) {
	out, err := r.Run(cmd)
	if err == nil {
		return true, nil
	}
	if code, ok := exitCode(err); ok && code == 1 {
		return false, nil
	}
	text := strings.TrimRight(string(out), " \t\r\n")
	if looksLikeSudoFailure(text) {
		return false, &SudoError{Output: firstNonEmpty(text, err.Error()), Err: err}
	}
	return false, &CommandError{Command: cmd, Output: text, Err: err}
}

func looksLikeSudoFailure(output string) bool {
	s := strings.ToLower(output)
	switch {
	case strings.Contains(s, "a password is required"),
		strings.Contains(s, "a terminal is required"),
		strings.Contains(s, "no tty present"),
		strings.Contains(s, "sudo: sorry"),
		strings.Contains(s, "sudo: command not found"),
		strings.Contains(s, "sudo: not found"):
		return true
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// shellQuote 将字符串安全地包成 POSIX shell 单引号参数。
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// sudoSh 以 root 身份执行一段 shell 脚本。命令必须由内部受控内容拼接。
func sudoSh(script string) string {
	return "sudo -n sh -c " + shellQuote(script)
}

// commandExists 判断远端是否存在某个可执行命令。
func commandExists(r Runner, name string) bool {
	ok, err := runBool(r, "command -v "+shellQuote(name)+" >/dev/null 2>&1")
	return err == nil && ok
}

// readFile 读取远端文件。普通读取失败时回退到 sudo -n cat。
// 第二个返回值表示文件是否存在。
func readFile(r Runner, path string) (string, bool, error) {
	out, err := run(r, "cat "+shellQuote(path)+" 2>&1")
	if err == nil {
		return out, true, nil
	}
	if isMissingOutput(out) {
		// 普通用户读不到时，可能是权限或路径问题，继续尝试 sudo。
	}
	sudoOut, sudoErr := run(r, sudoSh("cat "+shellQuote(path)))
	if sudoErr == nil {
		return sudoOut, true, nil
	}
	if isMissingOutput(out) || isMissingOutput(sudoOut) {
		return "", false, nil
	}
	// 两处都失败：优先返回更有价值的 sudo 错误（通常是权限提示）。
	if IsSudoError(sudoErr) {
		return "", false, sudoErr
	}
	return "", false, err
}

func isMissingOutput(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "no such file or directory") ||
		strings.Contains(s, "cannot open") && strings.Contains(s, "no such")
}

// writeFileRoot 以 root 身份覆盖写文件。tee 会保留原文件的 inode、属主与权限，
// 因此不会破坏 sshd_config、jail.local 等系统文件的权限与 SELinux 上下文。
func writeFileRoot(r Runner, path, content string) error {
	b64 := base64.StdEncoding.EncodeToString([]byte(content))
	script := fmt.Sprintf(
		"umask 022; printf %%s %s | base64 -d | tee %s >/dev/null",
		shellQuote(b64), shellQuote(path),
	)
	if _, err := run(r, sudoSh(script)); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", path, err)
	}
	return nil
}

// backupFile 在修改前备份文件，返回本次备份路径。
// 同时写入 README 约定的 <path>.bak，方便人工快速回滚。
func backupFile(r Runner, path string) (string, error) {
	ts := time.Now().Format("20060102-150405")
	backup := fmt.Sprintf("%s.guardshell-%s.bak", path, ts)
	script := fmt.Sprintf("cp -a %s %s", shellQuote(path), shellQuote(backup))
	if _, err := run(r, sudoSh(script)); err != nil {
		return "", fmt.Errorf("备份 %s 失败: %w", path, err)
	}
	// 兼容 README 中的固定备份名，失败不影响主流程。
	_, _ = run(r, sudoSh(fmt.Sprintf("cp -a %s %s.bak", shellQuote(path), shellQuote(path))))
	return backup, nil
}

// restoreFile 从备份恢复文件。
func restoreFile(r Runner, backup, path string) error {
	script := fmt.Sprintf("cp -a %s %s", shellQuote(backup), shellQuote(path))
	_, err := run(r, sudoSh(script))
	if err != nil {
		return fmt.Errorf("从备份恢复 %s 失败: %w", path, err)
	}
	return nil
}

// removeFileRoot 删除远端文件（不存在时视为成功）。
func removeFileRoot(r Runner, path string) error {
	script := fmt.Sprintf("rm -f %s", shellQuote(path))
	if _, err := run(r, sudoSh(script)); err != nil {
		return fmt.Errorf("删除 %s 失败: %w", path, err)
	}
	return nil
}
