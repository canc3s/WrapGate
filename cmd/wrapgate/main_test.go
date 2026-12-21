package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"wrapgate/internal/adb"
)

type fakeRunner struct {
	devices []adb.Device
	shellFn func(ctx context.Context, serial, cmd string) (string, error)
}

func (f *fakeRunner) List(context.Context) ([]adb.Device, error) { return f.devices, nil }
func (f *fakeRunner) Shell(ctx context.Context, serial, cmd string) (string, error) {
	if f.shellFn == nil {
		return "", nil
	}
	return f.shellFn(ctx, serial, cmd)
}
func (f *fakeRunner) Push(context.Context, string, string, string) error { return nil }
func (f *fakeRunner) Pull(context.Context, string, string, string) error { return nil }

func TestRunHelpAndVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("--help 应返回 0，实际 %d", code)
	}
	if !strings.Contains(out.String(), "新手 4 步快速上手") {
		t.Fatalf("帮助文本缺少用法说明: %s", out.String())
	}

	out.Reset()
	if code := run([]string{"version", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("version --json 应返回 0，实际 %d", code)
	}
	var payload map[string]string
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload["version"] == "" {
		t.Fatalf("version --json 输出解析失败: %s (%v)", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"unknown-cmd"}, &out, &errBuf); code != 2 {
		t.Fatalf("未知命令应返回退出码 2，实际 %d", code)
	}
}

func TestParseSubcommandFlags(t *testing.T) {
	var errBuf bytes.Buffer
	opts, err := parseSubcommandFlags("root", []string{"-s", "ABC", "-y", "--agent", "/tmp/bin", "--json"}, &errBuf)
	if err != nil {
		t.Fatalf("解析标志失败: %v", err)
	}
	if opts.serial != "ABC" || !opts.yes || opts.agent != "/tmp/bin" || !opts.jsonOut {
		t.Fatalf("解析结果不符预期: %+v", opts)
	}

	// 兼容位置参数 [serial]
	opts, err = parseSubcommandFlags("info", []string{"--json", "POS123"}, &errBuf)
	if err != nil || opts.serial != "POS123" || !opts.jsonOut {
		t.Fatalf("位置参数兼容解析失败: opts=%+v err=%v", opts, err)
	}
}

func TestPickDevice(t *testing.T) {
	ctx := context.Background()
	r := &fakeRunner{
		devices: []adb.Device{
			{Serial: "DEV1", State: "device"},
			{Serial: "DEV2", State: "unauthorized"},
		},
	}
	got, err := pick(ctx, r, "")
	if err != nil || got != "DEV1" {
		t.Fatalf("单台在线设备应自动选中 DEV1，实际 got=%q err=%v", got, err)
	}

	r.devices = append(r.devices, adb.Device{Serial: "DEV3", State: "device"})
	if _, err := pick(ctx, r, ""); err == nil {
		t.Fatalf("多台在线设备且未指定 serial 时应返回错误")
	}
	got, err = pick(ctx, r, "DEV3")
	if err != nil || got != "DEV3" {
		t.Fatalf("显式指定 DEV3 应成功，实际 got=%q err=%v", got, err)
	}

	// 仅有 unauthorized 设备时应给出精准授权提示
	rUnauth := &fakeRunner{devices: []adb.Device{{Serial: "U1", State: "unauthorized"}}}
	if _, err := pick(ctx, rUnauth, ""); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("unauthorized 应返回精准提示，实际: %v", err)
	}

	// 仅有 offline 设备时应给出插拔线提示
	rOff := &fakeRunner{devices: []adb.Device{{Serial: "O1", State: "offline"}}}
	if _, err := pick(ctx, rOff, ""); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("offline 应返回精准提示，实际: %v", err)
	}
}

func TestCmdDevicesJSON(t *testing.T) {
	var out, errBuf bytes.Buffer
	r := &fakeRunner{
		devices: []adb.Device{{Serial: "S1", State: "device", Props: map[string]string{"transport.model": "dada"}}},
	}
	code := cmdDevices(context.Background(), r, &out, &errBuf, cliOptions{jsonOut: true})
	if code != 0 || !strings.Contains(out.String(), `"S1"`) {
		t.Fatalf("cmdDevices JSON 输出异常: code=%d out=%s", code, out.String())
	}
}

func TestCmdInfoDoctorStatusVerify(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	r := &fakeRunner{
		devices: []adb.Device{{Serial: "S1", State: "device"}},
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			switch {
			case strings.Contains(cmd, "getprop"):
				return strings.Join([]string{
					"ro.product.model=24129PN74C",
					"ro.product.device=dada",
					"ro.product.cpu.abi=arm64-v8a",
					"ro.build.id=BP2A",
					"ro.build.version.security_patch=2026-01-01",
					"ro.build.version.release=16",
					"ro.build.version.sdk=36",
					"ro.build.type=user",
					"ro.boot.verifiedbootstate=green",
					"ro.boot.flash.locked=1",
				}, "\n"), nil
			case strings.Contains(cmd, "uname -r 2>/dev/null"):
				return strings.Join([]string{
					"kernel=6.6.77-android15-8-gf9a1d4bd8353-abogki440974771-4k",
					"selinux=Enforcing",
					"uid=2000",
					"tls=1",
					"user_state=RUNNING_UNLOCKED",
				}, "\n"), nil
			case strings.Contains(cmd, "/proc/config.gz"):
				return strings.Join([]string{
					"CONFIG_MODULES=y",
					"CONFIG_KPROBES=y",
					"CONFIG_MODVERSIONS=y",
					"CONFIG_SECURITY_SELINUX_DEVELOP=y",
					"# CONFIG_MODULE_SIG_FORCE is not set",
					"CONFIG_RANDSTRUCT_NONE=y",
				}, "\n"), nil
			case strings.Contains(cmd, "plat_sepolicy.cil"):
				return "2 2\n", nil
			case strings.Contains(cmd, "test -x /system/bin/su"):
				return "no\n", nil
			case strings.Contains(cmd, ":B26E"):
				return "no\n", nil
			case strings.Contains(cmd, "getenforce"):
				return "Enforcing\n", nil
			case strings.Contains(cmd, "/proc/modules"):
				return "0\n", nil
			case strings.Contains(cmd, "/dev/df*"):
				return "0\n", nil
			case strings.Contains(cmd, "sha256sum"):
				return strings.Repeat("a", 64) + "\n", nil
			default:
				return "", nil
			}
		},
	}

	var out, errBuf bytes.Buffer
	ctx := context.Background()

	if code := cmdInfo(ctx, r, &out, &errBuf, cliOptions{}); code != 0 || !strings.Contains(out.String(), "VERIFIED") {
		t.Fatalf("cmdInfo 文本输出异常: code=%d out=%s", code, out.String())
	}
	out.Reset()
	if code := cmdInfo(ctx, r, &out, &errBuf, cliOptions{jsonOut: true}); code != 0 || !strings.Contains(out.String(), `"exact"`) {
		t.Fatalf("cmdInfo JSON 输出异常: code=%d out=%s", code, out.String())
	}

	out.Reset()
	if code := cmdDoctor(ctx, r, &out, &errBuf, cliOptions{}); code != 0 || !strings.Contains(out.String(), "wrapgate root") {
		t.Fatalf("cmdDoctor 文本输出异常: code=%d out=%s", code, out.String())
	}
	out.Reset()
	if code := cmdDoctor(ctx, r, &out, &errBuf, cliOptions{jsonOut: true}); code != 0 || !strings.Contains(out.String(), `"passed": true`) {
		t.Fatalf("cmdDoctor JSON 输出异常: code=%d out=%s", code, out.String())
	}

	out.Reset()
	if code := cmdStatus(ctx, r, &out, &errBuf, cliOptions{jsonOut: true}); code != 0 || !strings.Contains(out.String(), `"root_mode": "none"`) {
		t.Fatalf("cmdStatus JSON 输出异常: code=%d out=%s", code, out.String())
	}

	out.Reset()
	if code := cmdVerify(ctx, r, &out, &errBuf, cliOptions{jsonOut: true}); code != 0 || !strings.Contains(out.String(), `"clean": true`) {
		t.Fatalf("cmdVerify JSON 输出异常: code=%d out=%s", code, out.String())
	}
}

func TestConfirmAndLastLines(t *testing.T) {
	var out bytes.Buffer
	if !confirm(&out, strings.NewReader("y\n"), "go? ") {
		t.Fatalf("输入 y 应返回 true")
	}
	if confirm(&out, strings.NewReader("n\n"), "go? ") {
		t.Fatalf("输入 n 应返回 false")
	}
	lines := lastLines("a\nb\nc\nd\n", 2)
	if len(lines) != 2 || lines[0] != "c" || lines[1] != "d" {
		t.Fatalf("lastLines 结果不符预期: %v", lines)
	}
}
