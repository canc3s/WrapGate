package device

import (
	"context"
	"errors"
	"strings"
	"testing"

	"wrapgate/internal/adb"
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

func TestParseKMI(t *testing.T) {
	cases := []struct {
		kernel string
		want   string
	}{
		{"6.6.77-android15-8-gf9a1d4bd8353-abogki440974771-4k", "android15-6.6"},
		{"6.12.10-android16-0-g1234", "android16-6.12"},
		{"6.18.1-android17.1-rc1", "android17-6.18"},
		{"6.6.50-custom-kernel", "linux-6.6"},
		{"invalid", ""},
	}
	for _, tc := range cases {
		if got := ParseKMI(tc.kernel); got != tc.want {
			t.Errorf("ParseKMI(%q) = %q，期望 %q", tc.kernel, got, tc.want)
		}
	}
}

func TestGetSuccess(t *testing.T) {
	r := &mockRunner{
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			if strings.Contains(cmd, "getprop") {
				return strings.Join([]string{
					"ro.product.manufacturer=Xiaomi",
					"ro.product.model=24129PN74C",
					"ro.product.device=dada",
					"ro.product.cpu.abi=arm64-v8a",
					"ro.build.id=BP2A.250605.031.A3",
					"ro.build.version.security_patch=2026-01-01",
					"ro.build.version.release=16",
					"ro.build.version.sdk=36",
					"ro.build.type=user",
					"ro.boot.verifiedbootstate=green",
					"ro.boot.flash.locked=1",
					"persist.log.tag=",
				}, "\n"), nil
			}
			return strings.Join([]string{
				"kernel=6.6.77-android15-8-gf9a1d4bd8353-abogki440974771-4k",
				"selinux=Enforcing",
				"uid=2000",
				"tls=1",
				"user_state=RUNNING_UNLOCKED",
			}, "\n"), nil
		},
	}

	info, err := Get(context.Background(), r, "TESTSERIAL01")
	if err != nil {
		t.Fatalf("Get 返回意外错误: %v", err)
	}
	if info.Model != "24129PN74C" || info.ABI != "arm64-v8a" || info.KMI != "android15-6.6" {
		t.Fatalf("设备属性解析不符预期: %+v", info)
	}
	if !info.TLSLoaded || info.UserState != "RUNNING_UNLOCKED" || info.SELinux != "Enforcing" {
		t.Fatalf("运行时字段解析不符预期: %+v", info)
	}
}

func TestGetErrors(t *testing.T) {
	r := &mockRunner{
		shellFn: func(context.Context, string, string) (string, error) {
			return "", errors.New("device offline")
		},
	}
	if _, err := Get(context.Background(), r, "SER1"); err == nil {
		t.Fatalf("属性读取失败时应返回错误")
	}
}
