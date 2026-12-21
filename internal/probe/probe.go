// Package probe 实现执行提权前必须通过的只读安全门禁检查。
// 该包严格只读，不会修改设备内存、内核模块或任何文件系统状态。
package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"wrapgate/internal/adb"
	"wrapgate/internal/device"
)

// Severity 表示单项门禁检查的严重级别。
type Severity int

const (
	Pass Severity = iota
	Warn
	Fail
)

// String 返回门禁级别的可读标签。
func (s Severity) String() string {
	switch s {
	case Pass:
		return "PASS"
	case Warn:
		return "WARN"
	case Fail:
		return "FAIL"
	default:
		return "UNKNOWN"
	}
}

// MarshalJSON 将严重级别序列化为字符串（PASS / WARN / FAIL）。
func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// Check 表示单项安全门禁检查的结果。
type Check struct {
	Name     string   `json:"name"`
	Severity Severity `json:"severity"`
	Detail   string   `json:"detail"`
}

// String 返回对齐后的单行门禁输出格式。
func (c Check) String() string {
	return fmt.Sprintf("[%s] %-28s %s", c.Severity.String(), c.Name, c.Detail)
}

// Report 汇总全部安全门禁检查结果。
type Report struct {
	Checks []Check `json:"checks"`
}

// Fails 返回阻断级（Fail）检查项数量。
func (r *Report) Fails() int {
	n := 0
	for _, c := range r.Checks {
		if c.Severity == Fail {
			n++
		}
	}
	return n
}

// Warns 返回警告级（Warn）检查项数量。
func (r *Report) Warns() int {
	n := 0
	for _, c := range r.Checks {
		if c.Severity == Warn {
			n++
		}
	}
	return n
}

// Passed 判断是否全部阻断级门禁均已通过。
func (r *Report) Passed() bool {
	return r.Fails() == 0
}

// Run 针对指定设备快照执行全部前置安全门禁检查。
//
// 参数:
//
//	ctx: 上下文（用于超时控制）
//	r: adb 执行器接口
//	info: 设备信息快照
//
// 返回:
//
//	完整门禁报告
func Run(ctx context.Context, runner adb.Runner, info *device.Info) *Report {
	rep := &Report{}
	add := func(name string, sev Severity, format string, a ...any) {
		rep.Checks = append(rep.Checks, Check{
			Name:     name,
			Severity: sev,
			Detail:   fmt.Sprintf(format, a...),
		})
	}

	// --- 访问状态与架构检查 ---
	if info.State != "device" {
		add("adb access", Fail, "state=%s (authorize the USB debugging prompt)", info.State)
	} else {
		add("adb access", Pass, "uid=%s", info.UID)
	}
	if info.UserState == "RUNNING_LOCKED" {
		add("user unlocked", Fail, "device is locked; unlock the screen first")
	} else if info.UserState == "" {
		add("user unlocked", Warn, "unable to determine user state")
	} else {
		add("user unlocked", Pass, "%s", info.UserState)
	}
	switch {
	case info.ABI == "arm64-v8a":
		add("cpu abi", Pass, "%s", info.ABI)
	case info.ABI == "":
		add("cpu abi", Warn, "unknown ABI (agent requires arm64-v8a)")
	default:
		add("cpu abi", Fail, "%s unsupported (agent is arm64-v8a only)", info.ABI)
	}

	// --- 内核 KMI 与补丁范围（DirtyWrap: v4.20 .. 早于 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68） ---
	kmi := info.KMI
	switch {
	case strings.HasPrefix(kmi, "android15-6.6"):
		add("kernel KMI", Pass, "%s (tested family)", kmi)
	case strings.HasPrefix(kmi, "android16-6.12"), strings.HasPrefix(kmi, "android17-6.18"):
		add("kernel KMI", Warn, "%s (in range but untested on hardware)", kmi)
	case strings.HasPrefix(kmi, "android12-"), strings.HasPrefix(kmi, "android13-"), strings.HasPrefix(kmi, "android14-"):
		add("kernel KMI", Fail, "%s (no splice_to_socket before 6.5; race mode not implemented)", kmi)
	default:
		add("kernel KMI", Fail, "%q not recognised", kmi)
	}
	if fixed, ver := KernelFixed(info.Kernel); fixed {
		add("kernel patch level", Fail, "kernel %s looks patched (>= %s)", info.Kernel, ver)
	} else {
		add("kernel patch level", Pass, "%s (%s)", shortKernel(info.Kernel), ver)
	}

	// --- 内核编译配置门禁（读取 /proc/config.gz） ---
	cfg, cfgErr := readConfig(ctx, runner, info.Serial)
	if cfgErr != nil {
		add("kernel config", Warn, "unreadable (/proc/config.gz): %v", cfgErr)
	} else {
		gate := func(name, key string, want bool) {
			v, ok := cfg[key]
			if !ok {
				add(name, Fail, "%s missing from config", key)
				return
			}
			if v == want {
				add(name, Pass, "%s=%v", key, v)
			} else {
				add(name, Fail, "%s=%v (need %v)", key, v, want)
			}
		}
		gate("modules enabled", "CONFIG_MODULES", true)
		gate("kprobes", "CONFIG_KPROBES", true)
		gate("modversions", "CONFIG_MODVERSIONS", true)
		gate("selinux develop", "CONFIG_SECURITY_SELINUX_DEVELOP", true)

		// MODULE_SIG_FORCE 必须关闭；仅开启 MODULE_SIG_PROTECT 不会阻断当前链路。
		if v, ok := cfg["CONFIG_MODULE_SIG_FORCE"]; ok && v {
			add("module sig force", Fail, "MODULE_SIG_FORCE=y rejects the unsigned module")
		} else {
			add("module sig force", Pass, "signature not enforced")
		}
		// CONFIG_RANDSTRUCT_NONE 为硬性安全门槛：结构体随机化会导致写 selinux_state 破坏内核内存。
		if v, ok := cfg["CONFIG_RANDSTRUCT_NONE"]; ok && v {
			add("randstruct", Pass, "CONFIG_RANDSTRUCT_NONE=y")
		} else {
			add("randstruct", Fail, "randstruct not NONE: writing selinux_state is unsafe, refuse")
		}
		if v, ok := cfg["CONFIG_STATIC_USERMODEHELPER"]; ok && v {
			add("static usermodehelper", Warn, "enabled; dfroot's path override is required (worked on HyperOS)")
		} else {
			add("static usermodehelper", Pass, "not set")
		}
	}

	// --- 运行时前置条件检查 ---
	// 兼容 kTLS 以模块加载（/proc/modules）和内核内建（CONFIG_TLS=y）两种场景。
	if info.TLSLoaded {
		add("tls module", Pass, "loaded")
	} else if cfg != nil && cfg["CONFIG_TLS"] {
		add("tls module", Pass, "built-in (CONFIG_TLS=y)")
	} else {
		add("tls module", Fail, "not loaded; DirtyWrap needs kTLS")
	}
	if info.SELinux == "Enforcing" {
		add("selinux state", Pass, "Enforcing (expected before root)")
	} else {
		add("selinux state", Warn, "%s before we started", info.SELinux)
	}
	if info.LogTag == "S" {
		add("log buffer", Fail, "persist.log.tag=S disables the libc++ sentry hook")
	} else {
		add("log buffer", Pass, "enabled")
	}
	bootSev := Pass
	bootDetail := fmt.Sprintf("locked, verified boot %s (best case: no bootloader changes)", info.BootState)
	if info.BootLocked != "1" {
		bootSev = Warn
		bootDetail = fmt.Sprintf("bootloader unlocked (boot=%s) - not required, but reduces safety", info.BootState)
	}
	add("bootloader", bootSev, "%s", bootDetail)

	// --- SELinux 策略规则检查（无需 root 权限即可读取 plat_sepolicy.cil） ---
	// 使用 || true 避免 grep 计数为 0 时以退出码 1 中断并误报为“无法检查”。
	policyCmd := `if [ -r /system/etc/selinux/plat_sepolicy.cil ]; then ` +
		`c1=$(grep -c 'allow domain system_lib_file' /system/etc/selinux/plat_sepolicy.cil 2>/dev/null || true); ` +
		`c2=$(grep -c 'allow domain crash_dump_exec' /system/etc/selinux/plat_sepolicy.cil 2>/dev/null || true); ` +
		`echo "${c1:-0} ${c2:-0}"; else echo "UNREADABLE"; fi`
	policy, perr := runner.Shell(ctx, info.Serial, policyCmd)
	if perr != nil {
		add("selinux policy", Warn, "cannot inspect: %v", perr)
	} else if strings.TrimSpace(policy) == "UNREADABLE" {
		add("selinux policy", Warn, "/system/etc/selinux/plat_sepolicy.cil unreadable")
	} else {
		parts := strings.Fields(policy)
		if len(parts) == 2 && parts[0] != "0" && parts[1] != "0" {
			add("selinux policy", Pass, "domain->crash_dump + domain->system_lib_file present")
		} else {
			add("selinux policy", Fail, "required AOSP rules missing (%v)", parts)
		}
	}
	return rep
}

func shortKernel(k string) string {
	f := strings.Split(k, "-")
	if len(f) > 2 {
		return f[0] + "-" + f[1]
	}
	return k
}

// fixedKernels 列出各稳定分支首次修复 DirtyWrap 的内核版本。
var fixedKernels = []struct{ major, minor, patch int }{
	{6, 1, 195}, {6, 6, 165}, {6, 12, 122}, {6, 18, 68},
}

// KernelFixed 判断给定内核版本是否已达到或超过已知修复版本。
func KernelFixed(kernel string) (bool, string) {
	var maj, min, pat int
	if _, err := fmt.Sscanf(kernel, "%d.%d.%d", &maj, &min, &pat); err != nil {
		return false, "unknown"
	}
	for _, f := range fixedKernels {
		if maj == f.major && min == f.minor && pat >= f.patch {
			return true, fmt.Sprintf("%d.%d.%d", f.major, f.minor, f.patch)
		}
	}
	if maj >= 7 {
		return true, "7.x"
	}
	return false, fmt.Sprintf("below the fixed release for the %d.%d line", maj, min)
}

// ParseKernelConfig 解析标准 Linux `/proc/config.gz` 解压后的配置文本。
// 正确处理 `CONFIG_FOO=y/m/n` 与 `# CONFIG_FOO is not set` 两种格式。
func ParseKernelConfig(content string) map[string]bool {
	cfg := make(map[string]bool)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// 处理注释形式的未启用配置项：`# CONFIG_FOO is not set`
		if strings.HasPrefix(line, "#") {
			trimmed := strings.TrimSpace(strings.TrimPrefix(line, "#"))
			if strings.HasSuffix(trimmed, " is not set") {
				key := strings.TrimSpace(strings.TrimSuffix(trimmed, " is not set"))
				if key != "" {
					cfg[key] = false
				}
			}
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			switch v {
			case "y", "m":
				cfg[k] = true
			case "n":
				cfg[k] = false
			}
		}
	}
	return cfg
}

func readConfig(ctx context.Context, r adb.Runner, serial string) (map[string]bool, error) {
	out, err := r.Shell(ctx, serial, "zcat /proc/config.gz 2>/dev/null")
	if err != nil || strings.TrimSpace(out) == "" {
		return nil, fmt.Errorf("no /proc/config.gz")
	}
	return ParseKernelConfig(out), nil
}
