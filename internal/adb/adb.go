// Package adb 封装对宿主机 adb 二进制的调用，提供设备枚举、Shell 执行及文件传输能力。
package adb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"
)

// DefaultTimeout 为普通 adb 命令的默认超时时间。
const DefaultTimeout = 30 * time.Second

// Runner 抽象 adb 传输层接口，便于上层模块解耦并进行无真机依赖的单元测试。
type Runner interface {
	List(ctx context.Context) ([]Device, error)
	Shell(ctx context.Context, serial, cmd string) (string, error)
	Push(ctx context.Context, serial, local, remote string) error
	Pull(ctx context.Context, serial, remote, local string) error
}

// Client 表示一个宿主机 adb 客户端实例，可与同一 adb server 下的多个设备通信。
type Client struct {
	Bin     string
	Timeout time.Duration
	Logger  *slog.Logger
}

// New 创建默认配置的 adb 客户端。
// 若环境变量 WRAPGATE_ADB 或 ADB 已设置，则优先使用对应路径。
func New() *Client {
	bin := os.Getenv("WRAPGATE_ADB")
	if bin == "" {
		bin = os.Getenv("ADB")
	}
	if bin == "" {
		bin = "adb"
	}
	return &Client{
		Bin:     bin,
		Timeout: DefaultTimeout,
		Logger:  slog.Default(),
	}
}

// Device 表示 `adb devices -l` 解析出的单个设备条目。
type Device struct {
	Serial string            `json:"serial"`
	State  string            `json:"state"` // device | unauthorized | offline
	Props  map[string]string `json:"props,omitempty"`
}

// Prop 返回设备的传输层属性（例如 transport.model）。
func (d *Device) Prop(key string) string {
	if d == nil || d.Props == nil {
		return ""
	}
	return d.Props[key]
}

// ParseDevicesList 解析 `adb devices -l` 的标准输出文本。
//
// 参数:
//
//	out: `adb devices -l` 的原始输出字符串
//
// 返回:
//
//	解析后的设备列表
func ParseDevicesList(out string) []Device {
	var devs []Device
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "List of devices") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		d := Device{
			Serial: fields[0],
			State:  fields[1],
			Props:  make(map[string]string),
		}
		for _, kv := range fields[2:] {
			if k, v, ok := strings.Cut(kv, ":"); ok {
				d.Props["transport."+k] = v
			}
		}
		devs = append(devs, d)
	}
	return devs
}

// List 枚举当前连接到 adb server 的所有设备及其传输状态。
func (c *Client) List(ctx context.Context) ([]Device, error) {
	out, err := c.run(ctx, "devices", "-l")
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, fmt.Errorf("未找到 adb 命令 (%s)。请先安装 Android Platform Tools（macOS: brew install android-platform-tools）或通过环境变量 WRAPGATE_ADB 指定路径", c.Bin)
		}
		return nil, fmt.Errorf("无法执行 adb devices: %w", err)
	}
	return ParseDevicesList(out), nil
}

// Shell 在目标设备上执行一条 shell 命令并返回标准输出。
func (c *Client) Shell(ctx context.Context, serial, cmd string) (string, error) {
	args := make([]string, 0, 4)
	if serial != "" {
		args = append(args, "-s", serial)
	}
	args = append(args, "shell", cmd)
	return c.run(ctx, args...)
}

// Push 将宿主机本地文件推送至设备指定路径。
func (c *Client) Push(ctx context.Context, serial, local, remote string) error {
	args := make([]string, 0, 5)
	if serial != "" {
		args = append(args, "-s", serial)
	}
	args = append(args, "push", local, remote)
	_, err := c.run(ctx, args...)
	return err
}

// Pull 从设备拉取文件至宿主机指定路径。
func (c *Client) Pull(ctx context.Context, serial, remote, local string) error {
	args := make([]string, 0, 5)
	if serial != "" {
		args = append(args, "-s", serial)
	}
	args = append(args, "pull", remote, local)
	_, err := c.run(ctx, args...)
	return err
}

// run 使用带超时控制的 context 执行底层 adb 命令，并记录调试日志。
func (c *Client) run(ctx context.Context, args ...string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}

	logger := c.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.Debug("执行 adb 命令", "bin", c.Bin, "args", args)

	cmd := exec.CommandContext(ctx, c.Bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return stdout.String(), fmt.Errorf("adb 命令超时 (%s): %w", strings.Join(args, " "), ctx.Err())
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		return stdout.String(), fmt.Errorf("adb %s 执行失败: %w (%s)", strings.Join(args, " "), err, msg)
	}
	return stdout.String(), nil
}
