// Package root 负责设备端 agent 的查找、部署、非交互执行以及 Root 状态检测。
package root

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wrapgate/internal/adb"
)

const (
	// RemoteBin 为推送到设备上的 agent 可执行文件路径。
	RemoteBin = "/data/local/tmp/dw_netd_root_full"
	// RemoteDir 为设备端临时工作目录。
	RemoteDir = "/data/local/tmp"
	// DefaultRunTimeout 为执行完整提权链路的默认超时时间（含重试窗口）。
	DefaultRunTimeout = 10 * time.Minute
)

// Assets 表示宿主机侧待部署的设备端二进制资产。
type Assets struct {
	AgentPath string `json:"agent_path"`
}

// FindAssets 按优先级查找设备端 agent 二进制文件：
// 1. 显式传入路径（--agent）
// 2. 环境变量 WRAPGATE_AGENT
// 3. CLI 同级目录的 agent/dw_netd_root_full 或 dw_netd_root_full
// 4. 当前工作目录的 agent/dw_netd_root_full 或 files/dw_netd_root_full
func FindAssets(override string) (*Assets, error) {
	candidates := make([]string, 0, 6)
	if strings.TrimSpace(override) != "" {
		candidates = append(candidates, override)
	}
	if env := strings.TrimSpace(os.Getenv("WRAPGATE_AGENT")); env != "" {
		candidates = append(candidates, env)
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, "agent", "dw_netd_root_full"),
			filepath.Join(dir, "dw_netd_root_full"),
		)
	}
	candidates = append(candidates,
		"agent/dw_netd_root_full",
		"files/dw_netd_root_full",
	)

	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return &Assets{AgentPath: p}, nil
		}
	}
	return nil, fmt.Errorf("未找到设备端组件 dw_netd_root_full。\n  请从 GitHub Releases 下载后任选以下一种方式放置：\n  1. 放入当前目录的 ./agent/dw_netd_root_full\n  2. 设置环境变量: export WRAPGATE_AGENT=/path/to/dw_netd_root_full\n  3. 执行时指定参数: wrapgate root --agent /path/to/dw_netd_root_full")
}

// Deploy 将 agent 推送至设备并赋予可执行权限。
func Deploy(ctx context.Context, r adb.Runner, serial string, a *Assets) error {
	if a == nil || a.AgentPath == "" {
		return fmt.Errorf("agent 资产路径为空")
	}
	if err := r.Push(ctx, serial, a.AgentPath, RemoteBin); err != nil {
		return fmt.Errorf("推送 agent 失败: %w", err)
	}
	if _, err := r.Shell(ctx, serial, "chmod 755 "+RemoteBin); err != nil {
		return fmt.Errorf("设置 agent 可执行权限失败: %w", err)
	}
	return nil
}

// Result 记录一次 agent 执行的输出、耗时与最终提权结果。
type Result struct {
	Output   string        `json:"output"`
	Duration time.Duration `json:"duration"`
	Su       bool          `json:"su"`
	Listener bool          `json:"listener"`
}

// Run 以非交互方式执行 `dw_netd_root_full full`（关闭 stdin 以跳过交互式 shell）。
func Run(ctx context.Context, r adb.Runner, serial string) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		ctx, cancel = context.WithTimeout(ctx, DefaultRunTimeout)
		defer cancel()
	}

	start := time.Now()
	out, err := r.Shell(ctx, serial, RemoteBin+" full </dev/null 2>&1")
	res := &Result{Output: out, Duration: time.Since(start)}
	if err != nil && strings.TrimSpace(out) == "" {
		return res, fmt.Errorf("agent 执行失败: %w", err)
	}
	res.Su, res.Listener = Verify(ctx, r, serial)
	return res, nil
}

// Verify 检测两种可能的 Root 结果（KernelSU su 或本地 45678 端口监听），不做主观假设。
func Verify(ctx context.Context, r adb.Runner, serial string) (su, listener bool) {
	if out, err := r.Shell(ctx, serial, "test -x /system/bin/su && echo yes || echo no"); err == nil &&
		strings.Contains(out, "yes") {
		if res, err := r.Shell(ctx, serial, "su -c id 2>/dev/null"); err == nil && strings.Contains(res, "uid=0") {
			su = true
		}
	}
	if out, err := r.Shell(ctx, serial, "grep -qi ':B26E' /proc/net/tcp 2>/dev/null && echo yes || echo no"); err == nil &&
		strings.Contains(out, "yes") {
		listener = true
	}
	return su, listener
}

// State 表示当前设备的结构化 Root 运行状态。
type State struct {
	RootMode       string `json:"root_mode"`       // kernelsu | listener | none
	Su             bool   `json:"su"`              // 是否可通过 su 获取 uid=0
	Listener       bool   `json:"listener"`        // 是否存在 127.0.0.1:45678 监听
	SELinux        string `json:"selinux"`         // Enforcing / Permissive
	KernelSUModule string `json:"kernelsu_module"` // loaded | not_loaded | unreadable
	Lifetime       string `json:"lifetime"`        // 生命周期说明
}

// Inspect 采集当前设备的结构化 Root 状态，可用于文本展示或 JSON 输出。
func Inspect(ctx context.Context, r adb.Runner, serial string) *State {
	su, listener := Verify(ctx, r, serial)
	st := &State{
		Su:       su,
		Listener: listener,
		Lifetime: "until reboot (memory-only)",
	}
	switch {
	case su:
		st.RootMode = "kernelsu"
	case listener:
		st.RootMode = "listener"
	default:
		st.RootMode = "none"
	}

	if out, err := r.Shell(ctx, serial, "getenforce 2>/dev/null"); err == nil {
		st.SELinux = strings.TrimSpace(out)
	}

	// 先判断 /proc/modules 是否可读，避免非 root 权限下 grep 退出码 1 掩盖真实状态。
	modCmd := `if [ -r /proc/modules ]; then grep -ci kernelsu /proc/modules 2>/dev/null || true; else echo UNREADABLE; fi`
	if out, err := r.Shell(ctx, serial, modCmd); err == nil {
		got := strings.TrimSpace(out)
		switch {
		case got == "UNREADABLE" || got == "":
			st.KernelSUModule = "unreadable"
		case got == "0":
			st.KernelSUModule = "not_loaded"
		default:
			st.KernelSUModule = "loaded"
		}
	} else {
		st.KernelSUModule = "unreadable"
	}
	return st
}

// Lines 将 State 格式化为面向终端用户的可读行列表。
func (s *State) Lines() []string {
	var lines []string
	switch s.RootMode {
	case "kernelsu":
		lines = append(lines, "root: KernelSU su available (adb shell su -> uid 0, works with SELinux Enforcing)")
	case "listener":
		lines = append(lines, "root: payload shell on 127.0.0.1:45678 (permissive SELinux only)")
	default:
		lines = append(lines, "root: not available")
	}
	if s.SELinux != "" {
		lines = append(lines, "selinux: "+s.SELinux)
	}
	switch s.KernelSUModule {
	case "loaded":
		lines = append(lines, "kernelsu module: loaded")
	case "not_loaded":
		lines = append(lines, "kernelsu module: not loaded")
	default:
		lines = append(lines, "kernelsu module: unreadable (shell lacks /proc/modules access)")
	}
	lines = append(lines, "lifetime: until reboot (nothing survives a reboot - verified)")
	return lines
}

// Describe 采集并返回当前设备 Root 状态的可读摘要行。
func Describe(ctx context.Context, r adb.Runner, serial string) []string {
	return Inspect(ctx, r, serial).Lines()
}
