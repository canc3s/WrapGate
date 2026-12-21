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
	fmt.Fprint(w, `WrapGate (wrapgate) - 带安全门禁的 Android 临时 Root 工具（无需解锁 Bootloader，重启即恢复）

新手 4 步快速上手:
  1. 手机开启「USB 调试」并连接电脑，检查连接:  wrapgate devices
  2. 运行只读安全体检（不会修改手机）:          wrapgate doctor
  3. 体检全部通过后获取临时 Root:               wrapgate root
  4. 用完重启手机并确认恢复干净状态:            adb reboot && wrapgate verify

全部子命令:
  devices             列出已连接的 Android 设备
  info                查看设备型号、内核版本与兼容性匹配状态
  doctor              运行全部前置安全体检（纯只读，绝对安全）
  record              手动记录提权前基线（root 时也会自动记录）
  root                通过安全体检后触发纯内存临时 Root
  status              查看当前是否已取得 Root 及生命周期
  verify              重启后核验手机是否完全恢复干净状态
  version             输出构建版本信息

常用选项:
  -s, --serial <id>   多台设备时指定序列号（也支持直接跟在命令后）
  --json              以 JSON 格式输出结果（便于脚本集成）
  -v, --verbose       输出调试日志（写入 stderr）
  -y, --yes           [root] 跳过交互确认提示
  --agent <path>      [root] 指定设备端组件路径（或设置环境变量 WRAPGATE_AGENT）
  --force             [record] 强制覆盖该设备已有基线

安全提示: 所有修改仅驻留内存，不解锁 Bootloader、不刷写分区，重启即可还原。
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
	var ready, unauthorized, offline []string
	for _, d := range devs {
		switch d.State {
		case "device":
			ready = append(ready, d.Serial)
		case "unauthorized":
			unauthorized = append(unauthorized, d.Serial)
		case "offline":
			offline = append(offline, d.Serial)
		}
	}
	switch len(ready) {
	case 0:
		if len(unauthorized) > 0 {
			return "", fmt.Errorf("检测到设备 (%s) 处于 unauthorized 状态：请解锁手机屏幕并在「允许 USB 调试」弹窗中点击允许", strings.Join(unauthorized, ", "))
		}
		if len(offline) > 0 {
			return "", fmt.Errorf("检测到设备 (%s) 处于 offline 状态：请重新插拔数据线或重开 USB 调试后重试", strings.Join(offline, ", "))
		}
		return "", fmt.Errorf("未检测到已授权的在线设备。\n  排查建议:\n  1. 确认手机已开启「开发者选项 -> USB 调试」并使用数据线连接电脑\n  2. 解锁手机屏幕，在弹出的「允许 USB 调试」对话框中点击允许\n  3. 运行 `wrapgate devices` 查看当前连接状态")
	case 1:
		return ready[0], nil
	default:
		return "", fmt.Errorf("检测到多台设备 (%s)，请通过 `-s <序列号>` 指定要操作的设备", strings.Join(ready, ", "))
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
		label := "VERIFIED"
		switch strings.ToLower(match.Record.Status) {
		case "partial":
			label = "PARTIAL"
		case "failed", "unsupported":
			label = "NOT SUPPORTED"
		}
		fmt.Fprintf(stdout, "compat       %s (%s, %s)\n  %s\n", label, match.Record.Status, match.Record.Verified, match.Record.Note)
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
		fmt.Fprintf(stdout, "RESULT: 发现 %d 项阻断级问题，为保护设备安全，WrapGate 将拒绝执行 Root。\n", n)
		fmt.Fprintln(stdout, "提示: 仅在以上 [FAIL] 项全部解决后才可继续；若属于内核已修复或配置不支持，则当前系统版本不适用本工具。")
		return 1
	}
	if w := rep.Warns(); w > 0 {
		fmt.Fprintf(stdout, "RESULT: 所有关键门禁均已通过（含 %d 项提示性 WARN，不影响执行）。\n", w)
	} else {
		fmt.Fprintln(stdout, "RESULT: 所有安全门禁全部通过！")
	}
	fmt.Fprintln(stdout, "下一步: 运行 `wrapgate root` 开始获取临时 Root。")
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
		fmt.Fprintf(stdout, "\n已安全中止: 存在 %d 项阻断级问题。请运行 `wrapgate doctor -s %s` 查看完整体检报告。\n", fails, s)
		return 1
	}

	fmt.Fprintf(stdout, "\n目标设备: %s (%s)，内核 %s\n", info.Model, info.BuildID, info.Kernel)
	fmt.Fprintln(stdout, "即将通过内存级漏洞获取【临时 Root】，执行前请知悉：")
	fmt.Fprintln(stdout, "  1. 纯内存生效：不解锁 Bootloader、不刷写系统分区，重启即可完全恢复。")
	fmt.Fprintln(stdout, "  2. 正常软重启现象：执行期间屏幕可能黑屏、重播开机动画或回到锁屏界面，")
	fmt.Fprintln(stdout, "     这属于用户态软重启（并非变砖），请保持数据线连接并耐心等待 1–5 分钟。")
	fmt.Fprintln(stdout, "  3. 仅建议在测试机使用，切勿在存储重要数据的主力机上操作。")
	if !opts.yes && !confirm(stdout, os.Stdin, "\n确认继续执行吗？[y/N] ") {
		fmt.Fprintln(stdout, "已取消操作（未对设备做任何改动）。")
		return 0
	}

	// 仅在设备处于 Enforcing 且尚未存在基线时自动记录基线，避免覆盖干净基线。
	fmt.Fprintln(stdout, "\n[1/4] 检查并记录恢复基线...")
	if info.SELinux == "Enforcing" {
		b, recErr := status.Record(ctx, r, status.DefaultStore(), s, false)
		if recErr == nil && len(b.Iptables) >= 16 {
			fmt.Fprintf(stdout, "      已记录干净基线: iptables=%s...\n", b.Iptables[:16])
		} else if errors.Is(recErr, status.ErrBaselineExists) && b != nil && len(b.Iptables) >= 16 {
			fmt.Fprintf(stdout, "      复用已有干净基线: iptables=%s...\n", b.Iptables[:16])
		}
	}

	assets, err := root.FindAssets(opts.agent)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintln(stdout, "[2/4] 推送设备端组件至 /data/local/tmp ...")
	if err := root.Deploy(ctx, r, s, assets); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintln(stdout, "[3/4] 正在执行临时 Root（耗时约 1–5 分钟，若出现开机动画/回锁屏属正常现象，请勿拔线）...")
	res, err := root.Run(ctx, r, s)
	if err != nil && res.Output == "" {
		return fail(stderr, err)
	}
	for _, line := range lastLines(res.Output, 25) {
		fmt.Fprintln(stdout, "   "+line)
	}
	fmt.Fprintf(stdout, "\n[4/4] 执行结束（耗时 %s），当前设备状态：\n", res.Duration.Round(1e6))
	for _, l := range root.Describe(ctx, r, s) {
		fmt.Fprintln(stdout, "   "+l)
	}
	if !res.Su && !res.Listener {
		fmt.Fprintln(stdout, "\n>> 未能成功获取 Root。建议先重启手机（adb reboot），开机解锁后运行 `wrapgate verify` 确认设备干净，再决定是否重试。")
		return 1
	}
	fmt.Fprintln(stdout, "\n>> 临时 Root 已就绪！常用后续命令：")
	if res.Su {
		fmt.Fprintf(stdout, "   进入 Root Shell:  adb -s %s shell su\n", s)
	} else if res.Listener {
		fmt.Fprintf(stdout, "   连接监听端口:     adb -s %s forward tcp:45678 tcp:45678\n", s)
	}
	fmt.Fprintf(stdout, "   查看当前状态:     wrapgate status -s %s\n", s)
	fmt.Fprintf(stdout, "   用完彻底恢复:     adb -s %s reboot  （开机后运行 wrapgate verify 核验）\n", s)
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
		fmt.Fprintln(stdout, "RESULT: 设备已完全恢复至干净的锁定状态。")
		return 0
	}
	fmt.Fprintln(stdout, "RESULT: 检测到内存或运行状态残留。")
	fmt.Fprintf(stdout, "建议: 请运行 `adb -s %s reboot` 重启手机，开机解锁后再次执行 `wrapgate verify` 即可恢复干净。\n", s)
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
