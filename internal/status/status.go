// Package status 负责提权前基线的记录、持久化管理，以及重启后的干净状态只读核验。
package status

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"wrapgate/internal/adb"
)

// ErrBaselineExists 表示目标设备已存在基线且未指定强制覆盖。
var ErrBaselineExists = errors.New("baseline already exists for this device")

// Baseline 记录提权前的干净设备基线，供 `verify` 对比使用。
type Baseline struct {
	Serial   string `json:"serial,omitempty"`
	Model    string `json:"model"`
	Kernel   string `json:"kernel"`
	Iptables string `json:"iptables_sha256"`
	Recorded string `json:"recorded"`
}

// Store 管理本地基线文件的读写，按设备序列号隔离存储。
type Store struct {
	Dir string
}

// DefaultStore 返回默认配置目录下的基线存储实例。
func DefaultStore() *Store {
	if d, err := os.UserConfigDir(); err == nil {
		return &Store{Dir: filepath.Join(d, "wrapgate")}
	}
	return &Store{Dir: "."}
}

var safeSerialRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitizeSerial(serial string) string {
	s := safeSerialRe.ReplaceAllString(strings.TrimSpace(serial), "_")
	if s == "" {
		return "default"
	}
	return s
}

func (s *Store) devicePath(serial string) string {
	return filepath.Join(s.Dir, "baselines", sanitizeSerial(serial)+".json")
}

func (s *Store) legacyPath() string {
	return filepath.Join(s.Dir, "baseline.json")
}

// Load 加载指定设备的基线；若按序列号未找到，则向后兼容尝试读取旧版全局 baseline.json。
func (s *Store) Load(serial string) *Baseline {
	for _, p := range []string{s.devicePath(serial), s.legacyPath()} {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var b Baseline
		if json.Unmarshal(data, &b) == nil && b.Iptables != "" {
			return &b
		}
	}
	return nil
}

// Save 将基线写入对应设备的基线文件。
func (s *Store) Save(serial string, b *Baseline) error {
	path := s.devicePath(serial)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

var timeNow = func() string { return time.Now().Format(time.RFC3339) }

// Record 采集并持久化指定设备的提权前基线（目前为 `/system/bin/iptables` 的 SHA-256）。
// 当 force 为 false 且该设备已有基线时，返回已有基线与 ErrBaselineExists，避免覆盖干净基线。
func Record(ctx context.Context, r adb.Runner, store *Store, serial string, force bool) (*Baseline, error) {
	if store == nil {
		store = DefaultStore()
	}
	if !force {
		if existing := store.Load(serial); existing != nil && (existing.Serial == "" || existing.Serial == serial) {
			return existing, ErrBaselineExists
		}
	}

	out, err := r.Shell(ctx, serial, "sha256sum /system/bin/iptables 2>/dev/null | cut -d' ' -f1")
	if err != nil {
		return nil, fmt.Errorf("无法计算 iptables 哈希: %w", err)
	}
	hash := strings.TrimSpace(out)
	if len(hash) != 64 {
		return nil, fmt.Errorf("iptables 哈希长度异常 (%d): %q", len(hash), hash)
	}

	b := &Baseline{
		Serial:   serial,
		Iptables: hash,
		Recorded: timeNow(),
	}
	if out, err := r.Shell(ctx, serial, "getprop ro.product.model"); err == nil {
		b.Model = strings.TrimSpace(out)
	}
	if out, err := r.Shell(ctx, serial, "uname -r"); err == nil {
		b.Kernel = strings.TrimSpace(out)
	}
	if err := store.Save(serial, b); err != nil {
		return nil, fmt.Errorf("保存基线文件失败: %w", err)
	}
	return b, nil
}

// CheckItem 表示重启核验报告中的单项检查结果。
type CheckItem struct {
	Name   string `json:"name"`
	Status string `json:"status"` // OK | DIRTY | INFO
	Detail string `json:"detail"`
}

// String 返回对齐后的单行核验输出。
func (c CheckItem) String() string {
	return fmt.Sprintf("[%-4s] %s", c.Status, c.Detail)
}

// Recovery 汇总重启后的干净状态核验结果。
type Recovery struct {
	Items  []CheckItem `json:"items"`
	Checks []string    `json:"checks"`
	Clean  bool        `json:"clean"`
}

// Check 执行只读核验，对比目标设备当前状态与已知干净基线：
// SELinux Enforcing、无 KernelSU 模块、无 payload 监听端口、无 shellcode 标记文件、iptables 哈希一致。
func Check(ctx context.Context, r adb.Runner, serial string, expectIptablesSHA string) *Recovery {
	rec := &Recovery{Clean: true}
	add := func(name, status, format string, a ...any) {
		detail := fmt.Sprintf(format, a...)
		if status == "DIRTY" {
			rec.Clean = false
		}
		item := CheckItem{Name: name, Status: status, Detail: detail}
		rec.Items = append(rec.Items, item)
		rec.Checks = append(rec.Checks, item.String())
	}

	// 1. SELinux 状态
	if out, err := r.Shell(ctx, serial, "getenforce 2>/dev/null"); err == nil {
		val := strings.TrimSpace(out)
		if val == "Enforcing" {
			add("selinux", "OK", "selinux=%s", val)
		} else {
			add("selinux", "DIRTY", "selinux=%s (expected Enforcing)", val)
		}
	} else {
		add("selinux", "DIRTY", "selinux: %v", err)
	}

	// 2. KernelSU 模块状态：先检查 /proc/modules 可读性，避免非 root 权限误报。
	modCmd := `if [ -r /proc/modules ]; then grep -ci kernelsu /proc/modules 2>/dev/null || true; else echo UNREADABLE; fi`
	if out, err := r.Shell(ctx, serial, modCmd); err == nil {
		got := strings.TrimSpace(out)
		switch {
		case got == "UNREADABLE" || got == "":
			add("kernelsu_module", "INFO", "kernelsu module: /proc/modules unreadable as shell (cannot confirm directly)")
		case got == "0":
			add("kernelsu_module", "OK", "kernelsu module: not loaded")
		default:
			add("kernelsu_module", "DIRTY", "kernelsu module: still loaded (%s)", got)
		}
	} else {
		add("kernelsu_module", "INFO", "kernelsu module: unable to inspect (%v)", err)
	}

	// 3. Payload 端口监听状态（127.0.0.1:45678 -> hex B26E）
	if out, err := r.Shell(ctx, serial, "grep -qi ':B26E' /proc/net/tcp 2>/dev/null && echo yes || echo no"); err == nil {
		val := strings.TrimSpace(out)
		if val == "no" {
			add("payload_listener", "OK", "payload listener present: no")
		} else {
			add("payload_listener", "DIRTY", "payload listener present: %s", val)
		}
	} else {
		add("payload_listener", "INFO", "payload listener: unable to inspect (%v)", err)
	}

	// 4. Shellcode 标记文件残留
	if out, err := r.Shell(ctx, serial, "ls /dev/df* /dev/dwdone* 2>/dev/null | wc -l"); err == nil {
		val := strings.TrimSpace(out)
		if val == "0" {
			add("shellcode_markers", "OK", "shellcode markers: 0")
		} else {
			add("shellcode_markers", "DIRTY", "shellcode markers: %s", val)
		}
	}

	// 5. iptables page-cache 完整性校验
	if out, err := r.Shell(ctx, serial, "sha256sum /system/bin/iptables 2>/dev/null | cut -d' ' -f1"); err == nil {
		got := strings.TrimSpace(out)
		if expectIptablesSHA != "" {
			if got == expectIptablesSHA {
				add("iptables_sha256", "OK", "iptables sha256=%s (matches baseline)", got)
			} else {
				add("iptables_sha256", "DIRTY", "iptables sha256=%s (expected %s)", got, expectIptablesSHA)
			}
		} else {
			add("iptables_sha256", "INFO", "iptables sha256=%s (no baseline recorded; run `wrapgate record` before rooting)", got)
		}
	} else {
		add("iptables_sha256", "DIRTY", "iptables sha256: unable to hash (%v)", err)
	}

	return rec
}
