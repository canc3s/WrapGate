package adb

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestParseDevicesList(t *testing.T) {
	raw := `List of devices attached
* daemon not running; starting now at tcp:5037
* daemon started successfully
TESTSERIAL01           device usb:13-4 product:dada model:24129PN74C device:dada transport_id:20
emulator-5554          unauthorized
brokenline
192.168.1.2:5555       offline transport_id:21
`
	devs := ParseDevicesList(raw)
	if len(devs) != 3 {
		t.Fatalf("期望解析出 3 台设备，实际 %d", len(devs))
	}
	if devs[0].Serial != "TESTSERIAL01" || devs[0].State != "device" {
		t.Fatalf("首台设备解析异常: %+v", devs[0])
	}
	if got := devs[0].Prop("transport.model"); got != "24129PN74C" {
		t.Fatalf("期望 transport.model=24129PN74C，实际 %q", got)
	}
	if devs[1].Serial != "emulator-5554" || devs[1].State != "unauthorized" {
		t.Fatalf("第二台设备解析异常: %+v", devs[1])
	}
	if devs[2].Serial != "192.168.1.2:5555" || devs[2].State != "offline" {
		t.Fatalf("第三台设备解析异常: %+v", devs[2])
	}

	var nilDev *Device
	if nilDev.Prop("any") != "" {
		t.Fatalf("nil Device.Prop 应返回空字符串")
	}
}

func TestNewRespectsEnv(t *testing.T) {
	t.Setenv("WRAPGATE_ADB", "/custom/wrapgate-adb")
	c := New()
	if c.Bin != "/custom/wrapgate-adb" {
		t.Fatalf("期望优先读取 WRAPGATE_ADB，实际 %q", c.Bin)
	}

	t.Setenv("WRAPGATE_ADB", "")
	t.Setenv("ADB", "/custom/adb")
	c = New()
	if c.Bin != "/custom/adb" {
		t.Fatalf("期望回退读取 ADB，实际 %q", c.Bin)
	}

	t.Setenv("ADB", "")
	c = New()
	if c.Bin != "adb" {
		t.Fatalf("期望默认 adb，实际 %q", c.Bin)
	}
}

func TestClientRunTimeoutAndError(t *testing.T) {
	// 使用系统 sleep 模拟超时，验证 Client.Timeout 确实生效。
	c := &Client{Bin: "sleep", Timeout: 80 * time.Millisecond}
	_, err := c.run(context.Background(), "2")
	if err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("期望返回超时错误，实际: %v", err)
	}

	// 不存在的命令应返回明确错误。
	bad := &Client{Bin: "/nonexistent/wrapgate-adb-bin", Timeout: time.Second}
	if _, err := bad.List(context.Background()); err == nil {
		t.Fatalf("不存在的 adb 路径应返回错误")
	}
}

func TestClientCommandDispatch(t *testing.T) {
	// 使用 /bin/echo 替代 adb 验证参数拼装是否符合预期。
	c := &Client{Bin: "echo", Timeout: time.Second}
	out, err := c.Shell(context.Background(), "SER123", "uname -r")
	if err != nil {
		t.Fatalf("Shell 调用失败: %v", err)
	}
	if got := strings.TrimSpace(out); got != "-s SER123 shell uname -r" {
		t.Fatalf("Shell 参数拼装异常: %q", got)
	}

	if err := c.Push(context.Background(), "SER123", "/a", "/b"); err != nil {
		t.Fatalf("Push 调用失败: %v", err)
	}
	if err := c.Pull(context.Background(), "SER123", "/b", "/a"); err != nil {
		t.Fatalf("Pull 调用失败: %v", err)
	}
}
