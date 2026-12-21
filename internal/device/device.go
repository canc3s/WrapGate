// Package device 采集目标 Android 设备的身份标识、内核与安全状态快照。
package device

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"wrapgate/internal/adb"
)

// Info 是 CLI 展示与安全门禁判定所依赖的设备只读快照。
type Info struct {
	Serial        string `json:"serial"`
	State         string `json:"state"`
	Manufacturer  string `json:"manufacturer,omitempty"`
	Model         string `json:"model"`
	Device        string `json:"device"`
	ABI           string `json:"abi"`
	BuildID       string `json:"build_id"`
	SecurityPatch string `json:"security_patch,omitempty"`
	Release       string `json:"release"`
	SDK           string `json:"sdk"`
	Kernel        string `json:"kernel"`
	KMI           string `json:"kmi"`        // 从内核版本解析出的 KMI，例如 android15-6.6
	BuildType     string `json:"build_type"` // user / userdebug
	SELinux       string `json:"selinux"`    // Enforcing / Permissive
	UID           string `json:"uid"`        // adb shell uid（通常为 2000）
	BootState     string `json:"boot_state"` // green / orange / yellow / red
	BootLocked    string `json:"boot_locked"`
	LogTag        string `json:"log_tag"`
	TLSLoaded     bool   `json:"tls_loaded"`
	UserState     string `json:"user_state"` // RUNNING_UNLOCKED / RUNNING_LOCKED
}

// 一次性通过 getprop 采集所需的系统属性，减少 adb 往返次数。
var propKeys = []string{
	"ro.product.manufacturer",
	"ro.product.model",
	"ro.product.device",
	"ro.product.cpu.abi",
	"ro.build.id",
	"ro.build.version.security_patch",
	"ro.build.version.release",
	"ro.build.version.sdk",
	"ro.build.type",
	"ro.boot.verifiedbootstate",
	"ro.boot.flash.locked",
	"persist.log.tag",
}

// Get 采集设备身份与运行时安全事实，仅执行只读 shell 命令。
//
// 参数:
//
//	ctx: 上下文（用于超时控制）
//	r: adb 执行器接口
//	serial: 目标设备序列号
//
// 返回:
//
//	设备信息快照或错误信息
func Get(ctx context.Context, r adb.Runner, serial string) (*Info, error) {
	info := &Info{Serial: serial}

	propCmd := `for p in ` + strings.Join(propKeys, " ") + `; do echo "$p=$(getprop $p)"; done`
	out, err := r.Shell(ctx, serial, propCmd)
	if err != nil {
		return nil, fmt.Errorf("无法读取设备属性（请确认设备已解锁并授权 USB 调试）: %w", err)
	}
	parseProps(info, out)

	// 使用带显式键名的单次 shell 采集运行时信息，避免某条子命令输出为空时造成行号错位。
	runtimeCmd := strings.Join([]string{
		`echo "kernel=$(uname -r 2>/dev/null)"`,
		`echo "selinux=$(getenforce 2>/dev/null)"`,
		`echo "uid=$(id -u 2>/dev/null)"`,
		`echo "tls=$(grep -cw tls /proc/modules 2>/dev/null || echo 0)"`,
		`echo "user_state=$(dumpsys user 2>/dev/null | grep -m1 'State:' | sed 's/.*State:[[:space:]]*//')"`,
	}, "; ")

	out, err = r.Shell(ctx, serial, runtimeCmd)
	if err != nil {
		return nil, fmt.Errorf("无法读取设备运行时状态: %w", err)
	}
	info.State = "device"
	parseRuntime(info, out)
	return info, nil
}

// parseProps 将 key=value 形式的 getprop 输出写入 Info 结构体。
func parseProps(info *Info, out string) {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "ro.product.manufacturer":
			info.Manufacturer = v
		case "ro.product.model":
			info.Model = v
		case "ro.product.device":
			info.Device = v
		case "ro.product.cpu.abi":
			info.ABI = v
		case "ro.build.id":
			info.BuildID = v
		case "ro.build.version.security_patch":
			info.SecurityPatch = v
		case "ro.build.version.release":
			info.Release = v
		case "ro.build.version.sdk":
			info.SDK = v
		case "ro.build.type":
			info.BuildType = v
		case "ro.boot.verifiedbootstate":
			info.BootState = v
		case "ro.boot.flash.locked":
			info.BootLocked = v
		case "persist.log.tag":
			info.LogTag = v
		}
	}
}

// parseRuntime 将运行时 key=value 输出写入 Info 结构体。
func parseRuntime(info *Info, out string) {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "kernel":
			info.Kernel = v
			info.KMI = ParseKMI(v)
		case "selinux":
			info.SELinux = v
		case "uid":
			info.UID = v
		case "tls":
			info.TLSLoaded = v != "" && v != "0"
		case "user_state":
			info.UserState = v
		}
	}
}

var (
	kmiRe = regexp.MustCompile(`android(\d+)[-.]`)
	verRe = regexp.MustCompile(`^(\d+)\.(\d+)`)
)

// ParseKMI 将内核版本字符串（例如 `6.6.77-android15-8-...`）解析为标准 KMI（`android15-6.6`）。
func ParseKMI(kernel string) string {
	if m := kmiRe.FindStringSubmatch(kernel); m != nil {
		if v := verRe.FindStringSubmatch(kernel); v != nil {
			return "android" + m[1] + "-" + v[1] + "." + v[2]
		}
	}
	if m := verRe.FindStringSubmatch(kernel); m != nil {
		return "linux-" + m[1] + "." + m[2]
	}
	return ""
}
