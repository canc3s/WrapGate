package probe

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"wrapgate/internal/adb"
	"wrapgate/internal/device"
)

type mockRunner struct {
	shellFn func(ctx context.Context, serial, cmd string) (string, error)
}

func (m *mockRunner) List(context.Context) ([]adb.Device, error) { return nil, nil }
func (m *mockRunner) Shell(ctx context.Context, serial, cmd string) (string, error) {
	return m.shellFn(ctx, serial, cmd)
}
func (m *mockRunner) Push(context.Context, string, string, string) error { return nil }
func (m *mockRunner) Pull(context.Context, string, string, string) error { return nil }

func TestParseKernelConfig(t *testing.T) {
	raw := `
# Linux/arm64 6.6.77 Kernel Configuration
CONFIG_MODULES=y
CONFIG_KPROBES=y
CONFIG_TLS=m
# CONFIG_MODULE_SIG_FORCE is not set
CONFIG_RANDSTRUCT_NONE=y
# CONFIG_STATIC_USERMODEHELPER is not set
CONFIG_FOO=n
`
	cfg := ParseKernelConfig(raw)
	if !cfg["CONFIG_MODULES"] || !cfg["CONFIG_KPROBES"] || !cfg["CONFIG_TLS"] || !cfg["CONFIG_RANDSTRUCT_NONE"] {
		t.Fatalf("已启用配置解析错误: %+v", cfg)
	}
	v, ok := cfg["CONFIG_MODULE_SIG_FORCE"]
	if !ok || v {
		t.Fatalf("注释形式 `# CONFIG_MODULE_SIG_FORCE is not set` 应解析为 false，实际 ok=%v v=%v", ok, v)
	}
	v, ok = cfg["CONFIG_STATIC_USERMODEHELPER"]
	if !ok || v {
		t.Fatalf("注释形式 `# CONFIG_STATIC_USERMODEHELPER is not set` 应解析为 false，实际 ok=%v v=%v", ok, v)
	}
	if cfg["CONFIG_FOO"] {
		t.Fatalf("CONFIG_FOO=n 应为 false")
	}
}

func TestKernelFixed(t *testing.T) {
	cases := []struct {
		kernel string
		fixed  bool
	}{
		{"6.6.77-android15-8", false},
		{"6.6.164-android15-8", false},
		{"6.6.165-android15-8", true},
		{"6.12.121-android16-0", false},
		{"6.12.122-android16-0", true},
		{"6.18.68-android17-0", true},
		{"7.0.1-android18-0", true},
		{"unparseable", false},
	}
	for _, tc := range cases {
		got, _ := KernelFixed(tc.kernel)
		if got != tc.fixed {
			t.Errorf("KernelFixed(%q) = %v，期望 %v", tc.kernel, got, tc.fixed)
		}
	}
}

func TestRunAllPassAndBuiltInTLS(t *testing.T) {
	info := &device.Info{
		Serial:     "SER1",
		State:      "device",
		UID:        "2000",
		ABI:        "arm64-v8a",
		Kernel:     "6.6.77-android15-8-g1234",
		KMI:        "android15-6.6",
		SELinux:    "Enforcing",
		BootLocked: "1",
		BootState:  "green",
		UserState:  "RUNNING_UNLOCKED",
		TLSLoaded:  false, // 通过 CONFIG_TLS=y 内建模式满足 kTLS 要求
	}
	r := &mockRunner{
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			if strings.Contains(cmd, "/proc/config.gz") {
				return strings.Join([]string{
					"CONFIG_MODULES=y",
					"CONFIG_KPROBES=y",
					"CONFIG_MODVERSIONS=y",
					"CONFIG_SECURITY_SELINUX_DEVELOP=y",
					"# CONFIG_MODULE_SIG_FORCE is not set",
					"CONFIG_RANDSTRUCT_NONE=y",
					"CONFIG_TLS=y",
				}, "\n"), nil
			}
			if strings.Contains(cmd, "plat_sepolicy.cil") {
				return "3 2\n", nil
			}
			return "", nil
		},
	}

	rep := Run(context.Background(), r, info)
	if !rep.Passed() || rep.Fails() != 0 {
		t.Fatalf("期望全部门禁通过，实际 fails=%d, checks=%+v", rep.Fails(), rep.Checks)
	}

	// 验证 JSON 序列化时 Severity 输出为字符串。
	data, err := json.Marshal(rep)
	if err != nil || !strings.Contains(string(data), `"PASS"`) {
		t.Fatalf("Report JSON 序列化异常: err=%v data=%s", err, string(data))
	}
}

func TestRunBlockingFailures(t *testing.T) {
	info := &device.Info{
		Serial:     "SER2",
		State:      "unauthorized",
		ABI:        "x86_64",
		Kernel:     "6.6.165-android15-8",
		KMI:        "android14-6.1",
		SELinux:    "Permissive",
		LogTag:     "S",
		BootLocked: "0",
		BootState:  "orange",
		UserState:  "RUNNING_LOCKED",
		TLSLoaded:  false,
	}
	r := &mockRunner{
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			if strings.Contains(cmd, "/proc/config.gz") {
				return strings.Join([]string{
					"CONFIG_MODULES=y",
					"CONFIG_KPROBES=n",
					"CONFIG_MODVERSIONS=y",
					"CONFIG_SECURITY_SELINUX_DEVELOP=y",
					"CONFIG_MODULE_SIG_FORCE=y",
					"# CONFIG_RANDSTRUCT_NONE is not set",
					"CONFIG_STATIC_USERMODEHELPER=y",
				}, "\n"), nil
			}
			if strings.Contains(cmd, "plat_sepolicy.cil") {
				return "0 1\n", nil
			}
			return "", nil
		},
	}

	rep := Run(context.Background(), r, info)
	if rep.Passed() || rep.Fails() < 8 {
		t.Fatalf("期望触发多个阻断项，实际 fails=%d", rep.Fails())
	}
	if rep.Warns() == 0 {
		t.Fatalf("期望存在警告项")
	}
}

func TestRunTLSStatesAndUnreadableConfig(t *testing.T) {
	baseInfo := device.Info{
		Serial:     "SER3",
		State:      "device",
		UID:        "2000",
		ABI:        "arm64-v8a",
		Kernel:     "6.12.81-android16-6",
		KMI:        "android16-6.12",
		SELinux:    "Enforcing",
		BootLocked: "1",
		BootState:  "green",
		UserState:  "RUNNING_UNLOCKED",
		TLSLoaded:  false,
	}

	// 1. # CONFIG_TLS is not set -> 应明确提示内核未编译 kTLS 并阻断
	rNoTLS := &mockRunner{
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			if strings.Contains(cmd, "/proc/config.gz") {
				return strings.Join([]string{
					"CONFIG_MODULES=y",
					"CONFIG_KPROBES=y",
					"CONFIG_MODVERSIONS=y",
					"CONFIG_SECURITY_SELINUX_DEVELOP=y",
					"CONFIG_RANDSTRUCT_NONE=y",
					"# CONFIG_TLS is not set",
				}, "\n"), nil
			}
			return "2 2\n", nil
		},
	}
	rep := Run(context.Background(), rNoTLS, &baseInfo)
	if rep.Passed() {
		t.Fatalf("# CONFIG_TLS is not set 应阻断通过")
	}
	foundNotSet := false
	for _, c := range rep.Checks {
		if c.Name == "tls module" && c.Severity == Fail && strings.Contains(c.Detail, "CONFIG_TLS 未启用") {
			foundNotSet = true
		}
	}
	if !foundNotSet {
		t.Fatalf("期望 tls module 给出 CONFIG_TLS 未启用 提示，实际: %+v", rep.Checks)
	}

	// 2. CONFIG_TLS=m 且未预加载 -> 应为 WARN 而非误判为 built-in
	rModTLS := &mockRunner{
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			if strings.Contains(cmd, "/proc/config.gz") {
				return strings.Join([]string{
					"CONFIG_MODULES=y",
					"CONFIG_KPROBES=y",
					"CONFIG_MODVERSIONS=y",
					"CONFIG_SECURITY_SELINUX_DEVELOP=y",
					"CONFIG_RANDSTRUCT_NONE=y",
					"CONFIG_TLS=m",
				}, "\n"), nil
			}
			return "2 2\n", nil
		},
	}
	repMod := Run(context.Background(), rModTLS, &baseInfo)
	if !repMod.Passed() {
		t.Fatalf("CONFIG_TLS=m 不应触发阻断: %+v", repMod.Checks)
	}
	foundModWarn := false
	for _, c := range repMod.Checks {
		if c.Name == "tls module" && c.Severity == Warn && strings.Contains(c.Detail, "CONFIG_TLS=m") {
			foundModWarn = true
		}
	}
	if !foundModWarn {
		t.Fatalf("期望 CONFIG_TLS=m 返回 WARN，实际: %+v", repMod.Checks)
	}

	// 3. /proc/config.gz 不可读 -> 必须阻断（无法确认 CONFIG_RANDSTRUCT_NONE）
	rNoCfg := &mockRunner{
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			if strings.Contains(cmd, "/proc/config.gz") {
				return "", nil
			}
			return "2 2\n", nil
		},
	}
	repNoCfg := Run(context.Background(), rNoCfg, &baseInfo)
	if repNoCfg.Passed() {
		t.Fatalf("/proc/config.gz 不可读时应阻断")
	}

	// 4. 低于 Linux 6.5 的内核 -> kernel patch level 应为 FAIL（避免与 kernel KMI 矛盾）
	oldKernel := baseInfo
	oldKernel.Kernel = "6.1.100-android14-11"
	oldKernel.KMI = "android14-6.1"
	repOld := Run(context.Background(), rModTLS, &oldKernel)
	foundBelow := false
	for _, c := range repOld.Checks {
		if c.Name == "kernel patch level" && c.Severity == Fail && strings.Contains(c.Detail, "below Linux 6.5") {
			foundBelow = true
		}
	}
	if !foundBelow {
		t.Fatalf("低于 6.5 内核期望 kernel patch level 报 FAIL，实际: %+v", repOld.Checks)
	}
}
