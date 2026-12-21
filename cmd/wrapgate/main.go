// wrapgate 是一个带只读前置安全门禁的 Android 临时 Root 命令行工具。
//
//	wrapgate devices             列出已连接的 adb 设备
//	wrapgate info [serial]       输出设备身份、安全状态与兼容性判定
//	wrapgate doctor [serial]     运行全部前置安全门禁检查（只读、安全）
//	wrapgate record [serial]     记录提权前基线（供 verify 对比）
//	wrapgate root [serial]       执行门禁检查、确认后触发临时 Root
//	wrapgate status [serial]     查看当前 Root 状态与生命周期
//	wrapgate verify [serial]     重启后干净状态核验
//	wrapgate version             显示构建版本信息
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"wrapgate/internal/adb"
	"wrapgate/internal/compat"
	"wrapgate/internal/device"
	"wrapgate/internal/probe"
	"wrapgate/internal/root"
	"wrapgate/internal/status"
)

// 以下构建元信息可通过 go build -ldflags 注入。
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

type cliOptions struct {
	serial  string
	jsonOut bool
	verbose bool
	yes     bool
	force   bool
	agent   string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run 解析命令行参数并分发到对应子命令，返回标准退出码（0 成功，1 执行/门禁失败，2 参数错误）。
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stdout)
		return 2
	}

	cmd := args[0]
	switch cmd {
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	case "-V", "--version", "version":
		opts := cliOptions{}
		fs := flag.NewFlagSet("version", flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.BoolVar(&opts.jsonOut, "json", false, "以 JSON 格式输出")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		return cmdVersion(stdout, opts.jsonOut)
	}

	opts, err := parseSubcommandFlags(cmd, args[1:], stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	level := slog.LevelWarn
	if opts.verbose {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)

	client := adb.New()
	client.Logger = logger
	ctx := context.Background()

	switch cmd {
	case "devices":
		return cmdDevices(ctx, client, stdout, stderr, opts)
	case "info":
		return cmdInfo(ctx, client, stdout, stderr, opts)
	case "doctor":
		return cmdDoctor(ctx, client, stdout, stderr, opts)
	case "root":
		return cmdRoot(ctx, client, stdout, stderr, opts)
	case "status":
		return cmdStatus(ctx, client, stdout, stderr, opts)
	case "record":
		return cmdRecord(ctx, client, stdout, stderr, opts)
	case "verify":
		return cmdVerify(ctx, client, stdout, stderr, opts)
	default:
		fmt.Fprintf(stderr, "未知命令 %q\n\n", cmd)
		usage(stderr)
		return 2
	}
}

// parseSubcommandFlags 解析各子命令的通用与专属标志，同时兼容位置参数 `[serial]`。
func parseSubcommandFlags(cmd string, args []string, stderr io.Writer) (cliOptions, error) {
	var opts cliOptions
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.StringVar(&opts.serial, "s", "", "目标设备序列号")
	fs.StringVar(&opts.serial, "serial", "", "目标设备序列号")
	fs.BoolVar(&opts.jsonOut, "json", false, "以 JSON 格式输出")
	fs.BoolVar(&opts.verbose, "v", false, "输出调试日志到 stderr")
	fs.BoolVar(&opts.verbose, "verbose", false, "输出调试日志到 stderr")

	switch cmd {
	case "root":
		fs.BoolVar(&opts.yes, "y", false, "跳过交互式确认提示")
		fs.BoolVar(&opts.yes, "yes", false, "跳过交互式确认提示")
		fs.StringVar(&opts.agent, "agent", "", "显式指定设备端 agent 二进制路径")
	case "record":
		fs.BoolVar(&opts.force, "force", false, "强制覆盖该设备已有的基线文件")
	}

	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if opts.serial == "" && fs.NArg() > 0 {
		opts.serial = fs.Arg(0)
	}
	return opts, nil
}

func usage(w io.Writer) {
	fmt.Fprint(w, `wrapgate - 基于 DirtyWrap 且带前置安全门禁的 Android 临时 Root 工具

用法:
  wrapgate <command> [flags] [serial]

子命令:
  devices             列出已连接的 adb 设备
  info                输出设备身份、安全状态与兼容性判定
  doctor              运行全部前置安全门禁检查（只读、安全）
  record              记录提权前基线（建议在首次 root 前执行）
  root                通过门禁检查后触发临时 Root
  status              查看当前 Root 状态与生命周期
  verify              重启后干净状态核验
  version             输出构建版本信息

常用选项:
  -s, --serial <id>   指定目标设备序列号（也支持位置参数）
  --json              以 JSON 格式输出结果（便于脚本集成）
  -v, --verbose       输出调试日志（写入 stderr）
  -y, --yes           [root] 跳过交互确认提示
  --agent <path>      [root] 指定设备端 agent 路径（或设置 WRAPGATE_AGENT）
  --force             [record] 强制覆盖该设备已有基线

提示: Root 仅驻留内存，重启设备即可完全恢复。
`)
}

func cmdVersion(stdout io.Writer, jsonOut bool) int {
	if jsonOut {
		writeJSON(stdout, map[string]string{
			"version":    version,
			"commit":     commit,
			"build_date": buildDate,
		})
		return 0
	}
	fmt.Fprintf(stdout, "wrapgate %s (commit=%s, built=%s)\n", version, commit, buildDate)
	return 0
}

// pick 根据用户指定的 serial 或当前在线设备列表选定唯一目标设备。
func pick(ctx context.Context, r adb.Runner, serial string) (string, error) {
	devs, err := r.List(ctx)
	if err != nil {
		return "", err
	}
	if serial != "" {
		for _, d := range devs {
			if d.Serial == serial {
				return d.Serial, nil
			}
		}
		return "", fmt.Errorf("未找到序列号为 %s 的已连接设备", serial)
	}
	var ready []string
	for _, d := range devs {
		if d.State == "device" {
			ready = append(ready, d.Serial)
		}
	}
	switch len(ready) {
	case 0:
		return "", fmt.Errorf("未检测到已授权的在线设备（请开启 USB 调试并允许授权弹窗）")
	case 1:
		return ready[0], nil
	default:
		return "", fmt.Errorf("检测到多台设备 (%s)，请通过 -s <serial> 指定目标设备", strings.Join(ready, ", "))
	}
}

func resolveDevice(ctx context.Context, r adb.Runner, serial string) (*device.Info, string, error) {
	s, err := pick(ctx, r, serial)
	if err != nil {
		return nil, "", err
	}
	info, err := device.Get(ctx, r, s)
	if err != nil {
		return nil, "", err
	}
	return info, s, nil
}

func cmdDevices(ctx context.Context, r adb.Runner, stdout, stderr io.Writer, opts cliOptions) int {
	devs, err := r.List(ctx)
	if err != nil {
		return fail(stderr, err)
	}
	if opts.jsonOut {
		if devs == nil {
			devs = []adb.Device{}
		}
		writeJSON(stdout, map[string]any{"devices": devs})
		return 0
	}
	if len(devs) == 0 {
		fmt.Fprintln(stdout, "no devices attached")
		return 0
	}
	for _, d := range devs {
		fmt.Fprintf(stdout, "%-16s %-12s %s\n", d.Serial, d.State, d.Prop("transport.model"))
	}
	return 0
}

func cmdInfo(ctx context.Context, r adb.Runner, stdout, stderr io.Writer, opts cliOptions) int {
	info, _, err := resolveDevice(ctx, r, opts.serial)
	if err != nil {
		return fail(stderr, err)
	}
	var match compat.Match
	if lib, lerr := compat.Load(); lerr == nil {
		match = lib.Lookup(info.Model, info.Kernel, info.KMI)
	} else {
		match = compat.Match{Level: "unknown"}
	}

	if opts.jsonOut {
		writeJSON(stdout, map[string]any{
			"device": info,
			"compat": match,
		})
		return 0
	}

	fmt.Fprintf(stdout, "model        %s (%s)\n", info.Model, info.Device)
	if info.ABI != "" {
		fmt.Fprintf(stdout, "abi          %s\n", info.ABI)
	}
	fmt.Fprintf(stdout, "build        %s / Android %s (SDK %s, %s)\n", info.BuildID, info.Release, info.SDK, info.BuildType)
	if info.SecurityPatch != "" {
		fmt.Fprintf(stdout, "patch        %s\n", info.SecurityPatch)
	}
	fmt.Fprintf(stdout, "kernel       %s\n", info.Kernel)
	fmt.Fprintf(stdout, "KMI          %s\n", info.KMI)
	fmt.Fprintf(stdout, "security     selinux=%s uid=%s bootloader=%s(boot=%s)\n",
		info.SELinux, info.UID, locked(info.BootLocked), info.BootState)
	fmt.Fprintf(stdout, "state        %s\n", info.UserState)

	switch match.Level {
	case "exact":
		fmt.Fprintf(stdout, "compat       VERIFIED (%s, %s)\n  %s\n", match.Record.Status, match.Record.Verified, match.Record.Note)
	case "model-kmi":
		fmt.Fprintf(stdout, "compat       mostly verified (same model + KMI %s, different kernel build)\n  %s\n", match.Record.KMI, match.Record.Note)
	case "model":
		fmt.Fprintln(stdout, "compat       model known, this kernel build is untested")
	default:
		fmt.Fprintln(stdout, "compat       unknown device - treat as experimental")
	}
	return 0
}

func locked(v string) string {
	if v == "1" {
		return "locked"
	}
	return "unlocked"
}

func cmdDoctor(ctx context.Context, r adb.Runner, stdout, stderr io.Writer, opts cliOptions) int {
	info, _, err := resolveDevice(ctx, r, opts.serial)
	if err != nil {
		return fail(stderr, err)
	}
	rep := probe.Run(ctx, r, info)
	if opts.jsonOut {
		writeJSON(stdout, map[string]any{
			"serial": info.Serial,
			"passed": rep.Passed(),
			"fails":  rep.Fails(),
			"warns":  rep.Warns(),
			"checks": rep.Checks,
		})
		if !rep.Passed() {
			return 1
		}
		return 0
	}

	for _, ch := range rep.Checks {
		fmt.Fprintln(stdout, ch)
	}
	fmt.Fprintln(stdout)
	if n := rep.Fails(); n > 0 {
		fmt.Fprintf(stdout, "RESULT: %d blocking issue(s). Root is refused until they are resolved.\n", n)
		return 1
	}
	fmt.Fprintln(stdout, "RESULT: all gates passed. `wrapgate root` is allowed.")
	return 0
}

func cmdRoot(ctx context.Context, r adb.Runner, stdout, stderr io.Writer, opts cliOptions) int {
	info, s, err := resolveDevice(ctx, r, opts.serial)
	if err != nil {
		return fail(stderr, err)
	}
	rep := probe.Run(ctx, r, info)
	fails := 0
	for _, ch := range rep.Checks {
		if ch.Severity == probe.Fail {
			fmt.Fprintln(stdout, ch)
			fails++
		}
	}
	if fails > 0 {
		fmt.Fprintf(stdout, "\nrefusing to continue: %d blocking issue(s). Run `wrapgate doctor -s %s` for details.\n", fails, s)
		return 1
	}

	fmt.Fprintf(stdout, "\nDevice: %s (%s), kernel %s\n", info.Model, info.BuildID, info.Kernel)
	fmt.Fprintln(stdout, "This grants TEMPORARY root by exploiting the running kernel.")
	fmt.Fprintln(stdout, "  - SELinux will be switched off for the duration; a kernel module is loaded.")
	fmt.Fprintln(stdout, "  - Everything is in memory: a reboot restores the device.")
	fmt.Fprintln(stdout, "  - Do not run this on a device you depend on.")
	if !opts.yes && !confirm(stdout, os.Stdin, "Continue? [y/N] ") {
		fmt.Fprintln(stdout, "aborted")
		return 0
	}

	// 仅在设备处于 Enforcing 且尚未存在基线时自动记录基线，避免覆盖干净基线。
	if info.SELinux == "Enforcing" {
		b, recErr := status.Record(ctx, r, status.DefaultStore(), s, false)
		if recErr == nil && len(b.Iptables) >= 16 {
			fmt.Fprintf(stdout, ">> baseline recorded: iptables=%s...\n", b.Iptables[:16])
		} else if errors.Is(recErr, status.ErrBaselineExists) && b != nil && len(b.Iptables) >= 16 {
			fmt.Fprintf(stdout, ">> using existing baseline: iptables=%s...\n", b.Iptables[:16])
		}
	}

	assets, err := root.FindAssets(opts.agent)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintln(stdout, "\n>> deploying agent")
	if err := root.Deploy(ctx, r, s, assets); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintln(stdout, ">> running exploit (this can take 1-5 minutes)")
	res, err := root.Run(ctx, r, s)
	if err != nil && res.Output == "" {
		return fail(stderr, err)
	}
	for _, line := range lastLines(res.Output, 25) {
		fmt.Fprintln(stdout, "   "+line)
	}
	fmt.Fprintf(stdout, "\n>> finished in %s\n", res.Duration.Round(1e6))
	for _, l := range root.Describe(ctx, r, s) {
		fmt.Fprintln(stdout, "   "+l)
	}
	if !res.Su && !res.Listener {
		fmt.Fprintln(stdout, "\n>> FAILED: no root came up. Run `wrapgate verify` after a reboot to confirm the device is clean.")
		return 1
	}
	fmt.Fprintln(stdout, "\n>> done. Reboot the device when you are finished to restore it.")
	return 0
}

func cmdStatus(ctx context.Context, r adb.Runner, stdout, stderr io.Writer, opts cliOptions) int {
	_, s, err := resolveDevice(ctx, r, opts.serial)
	if err != nil {
		return fail(stderr, err)
	}
	st := root.Inspect(ctx, r, s)
	if opts.jsonOut {
		writeJSON(stdout, map[string]any{
			"serial": s,
			"status": st,
		})
		return 0
	}
	for _, l := range st.Lines() {
		fmt.Fprintln(stdout, l)
	}
	return 0
}

func cmdRecord(ctx context.Context, r adb.Runner, stdout, stderr io.Writer, opts cliOptions) int {
	_, s, err := resolveDevice(ctx, r, opts.serial)
	if err != nil {
		return fail(stderr, err)
	}
	b, err := status.Record(ctx, r, status.DefaultStore(), s, opts.force)
	if errors.Is(err, status.ErrBaselineExists) {
		if opts.jsonOut {
			writeJSON(stdout, map[string]any{
				"serial":   s,
				"existed":  true,
				"baseline": b,
			})
			return 0
		}
		fmt.Fprintf(stdout, "baseline already exists for %s (recorded %s); pass --force to overwrite\n  iptables sha256=%s\n",
			s, b.Recorded, b.Iptables)
		return 0
	}
	if err != nil {
		return fail(stderr, err)
	}
	if opts.jsonOut {
		writeJSON(stdout, map[string]any{
			"serial":   s,
			"existed":  false,
			"baseline": b,
		})
		return 0
	}
	fmt.Fprintf(stdout, "recorded baseline: model=%s kernel=%s\n  iptables sha256=%s\n", b.Model, b.Kernel, b.Iptables)
	return 0
}

func cmdVerify(ctx context.Context, r adb.Runner, stdout, stderr io.Writer, opts cliOptions) int {
	_, s, err := resolveDevice(ctx, r, opts.serial)
	if err != nil {
		return fail(stderr, err)
	}
	base := status.DefaultStore().Load(s)
	expect := ""
	if base != nil {
		expect = base.Iptables
	}
	rec := status.Check(ctx, r, s, expect)
	if opts.jsonOut {
		writeJSON(stdout, map[string]any{
			"serial":   s,
			"baseline": base,
			"clean":    rec.Clean,
			"items":    rec.Items,
		})
		if !rec.Clean {
			return 1
		}
		return 0
	}

	if base != nil {
		fmt.Fprintf(stdout, "baseline: %s on %s (recorded %s)\n", base.Model, base.Kernel, base.Recorded)
	}
	for _, l := range rec.Checks {
		fmt.Fprintln(stdout, l)
	}
	fmt.Fprintln(stdout)
	if rec.Clean {
		fmt.Fprintln(stdout, "RESULT: device is back to a clean locked state.")
		return 0
	}
	fmt.Fprintln(stdout, "RESULT: residual state found. A reboot is the reliable way to clear it.")
	return 1
}

func lastLines(s string, n int) []string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

func confirm(w io.Writer, r io.Reader, prompt string) bool {
	fmt.Fprint(w, prompt)
	sc := bufio.NewScanner(r)
	if !sc.Scan() {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(sc.Text()))
	return ans == "y" || ans == "yes"
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "error:", err)
	return 1
}
