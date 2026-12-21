# WrapGate (`wrapgate`)

[中文](README.md) | [English](README_EN.md)

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**基于 DirtyWrap 且带只读前置安全门禁的 Android 临时 Root 命令行工具。**

通过 `adb` 对受支持的 ARM64 Android 设备执行完整的只读前置检查（内核 KMI、补丁水位、`CONFIG_RANDSTRUCT_NONE`、kTLS、SELinux 策略等），在所有安全门禁通过后才允许触发纯内存临时 Root，并在重启后提供基线对比核验。

> **免责声明**：本工具仅用于合法授权的安全研究与自有测试设备调试。请勿用于主力机或未经授权的设备，详情见 [SECURITY.md](SECURITY.md)。

---

## 核心设计原则

1. **安全优先于成功**：任一阻断级门禁失败时，`wrapgate root` 强制拒绝执行。最关键的硬性门禁是 `CONFIG_RANDSTRUCT_NONE`——缺少该配置时写 `selinux_state` 会破坏随机化结构体内存。门禁是强制执行的代码，而非文档提示。
2. **全程透明可审计**：每个命令都会打印实际采集与判定的事实；支持 `--json` 结构化输出，便于与自动化测试脚本集成。
3. **可构造的恢复验证**：Root 仅驻留内存，不修改分区与 Bootloader。`wrapgate record` 按设备序列号独立记录提权前基线（默认不覆盖已有干净基线），`wrapgate verify` 在重启后核验设备是否恢复至干净状态。
4. **明确声明临时性**：`wrapgate status` 始终明确提示生命周期为 `until reboot`（重启即恢复），不制造持久化错觉。

---

## 命令一览

```text
wrapgate devices             列出已连接的 adb 设备
wrapgate info                输出设备身份、安全状态与兼容性判定
wrapgate doctor              运行全部前置安全门禁检查（只读、安全）
wrapgate record              记录提权前基线（建议在首次 root 前执行）
wrapgate root                通过门禁检查、确认后触发临时 Root
wrapgate status              查看当前 Root 状态与生命周期
wrapgate verify              重启后干净状态核验
wrapgate version             显示构建版本信息
```

常用选项：
- `-s, --serial <id>`：指定目标设备序列号（同时向后兼容位置参数 `[serial]`）
- `--json`：输出标准 JSON（适用于 `devices` / `info` / `doctor` / `status` / `record` / `verify` / `version`）
- `-v, --verbose`：输出调试日志到 `stderr`（不污染 `stdout`）
- `-y, --yes`：`root` 命令跳过交互确认提示
- `--agent <path>`：`root` 命令显式指定设备端 agent 路径（或设置环境变量 `WRAPGATE_AGENT`）
- `--force`：`record` 命令强制覆盖该设备已有基线

---

## 安装与构建

### 1. 构建 CLI（零第三方依赖）

环境要求：Go 1.22+、宿主机已安装 `adb`（可通过 `WRAPGATE_ADB` 或 `ADB` 环境变量自定义路径）。

```bash
git clone <your-repo-url>
cd wrapgate
make build
```

或使用 `go build` 直接构建：

```bash
go build -o wrapgate ./cmd/wrapgate
```

### 2. 获取设备端 Agent

为保持源码仓库轻量化，设备端预编译二进制 `dw_netd_root_full`（ARM64 ELF）**不提交至 Git 仓库**，请从 **GitHub Releases** 下载并校验 SHA-256 后，按以下任一方式放置：

- 放置于 `./agent/dw_netd_root_full`（或与 `wrapgate` 同级目录）
- 通过环境变量指定：`export WRAPGATE_AGENT=/path/to/dw_netd_root_full`
- 执行时通过参数指定：`wrapgate root --agent /path/to/dw_netd_root_full`

---

## 快速开始

```bash
# 1. 查看已连接设备
./wrapgate devices

# 2. 查看设备身份、KMI 与兼容性库匹配情况
./wrapgate info

# 3. 执行只读安全门禁检查（完全安全，不会修改设备）
./wrapgate doctor

# 4. 在首次提权前记录干净基线
./wrapgate record

# 5. 执行临时 Root（所有门禁通过后生效）
./wrapgate root

# 6. 查看当前 Root 状态（支持 --json）
./wrapgate status --json

# 7. 使用完毕重启设备后，核验是否恢复至干净状态
./wrapgate verify
```

---

## 前置安全门禁清单

| 门禁项 | 级别 | 作用与原因 |
| --- | --- | --- |
| `adb access` | FAIL | 验证设备已授权且 shell 可用 |
| `user unlocked` | FAIL | `RUNNING_LOCKED` 状态下 `/data/user` 不可用，无法正常工作 |
| `cpu abi` | FAIL | 设备端 agent 仅支持 `arm64-v8a`，防止在 x86/32 位环境误执行 |
| `kernel KMI` | FAIL / WARN | 写入原语依赖 `splice_to_socket`（>= 6.5）；`android15-6.6` 已验证，`16-6.12` / `17-6.18` 为警告 |
| `kernel patch level` | FAIL | 阻断已修复 DirtyWrap 的内核版本（`>= 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.x`） |
| `CONFIG_MODULES / KPROBES / MODVERSIONS / SELINUX_DEVELOP` | FAIL | 缺少任一内核配置会导致模块无法加载或提权失败 |
| `CONFIG_MODULE_SIG_FORCE` | FAIL | 开启强制模块签名校验时会拒绝未签名模块 |
| **`CONFIG_RANDSTRUCT_NONE`** | **FAIL** | **硬性安全门禁**：结构体随机化会导致写 `selinux_state` 破坏内核内存 |
| `CONFIG_STATIC_USERMODEHELPER` | WARN | 开启后需要走 dfroot 路径覆盖（已在 HyperOS 实测通过） |
| `tls module` | FAIL | DirtyWrap 依赖 kTLS，兼容模块加载（`/proc/modules`）与内建（`CONFIG_TLS=y`） |
| `log buffer` | FAIL | `persist.log.tag=S` 会禁用 libc++ sentry hook |
| `selinux policy` | FAIL | 验证 `plat_sepolicy.cil` 存在 `domain -> crash_dump_exec` 与 `domain -> system_lib_file` |

---

## 已验证设备

已验证记录维护在 [internal/compat/devices.json](internal/compat/devices.json)：

- **OnePlus CPH2653**（`OP5D55L1`），Android 16，`6.6.144-android15-8`：完整链路通过（含 netd re-exec 触发器）。
- **Xiaomi 24129PN74C**（`dada`），HyperOS `3.0.303.0`，`6.6.77-android15-8`：HyperOS 下 netd 触发器不触发，agent 自动回退至 LKM usermodehelper 路径，KernelSU `late-load` 成功提供 `u:r:ksu:s0` 的 `su` 且 SELinux 恢复 Enforcing，已通过重启恢复验证。

未收录设备会明确标注为 `unknown device - treat as experimental`，欢迎参考 [CONTRIBUTING.md](CONTRIBUTING.md) 提交新机型实测报告。

---

## 项目架构

```text
wrapgate/
├── cmd/wrapgate/           # CLI 入口、参数解析、JSON/文本渲染与版本信息
├── internal/
│   ├── adb/             # adb Runner 接口与带超时的命令封装
│   ├── compat/          # 内嵌已验证设备库 (devices.json) 与分级匹配
│   ├── device/          # 设备属性与运行时安全事实只读采集、KMI 解析
│   ├── probe/           # 只读前置安全门禁引擎
│   ├── root/            # agent 定位、推送、执行与 Root 状态探测
│   └── status/          # 按设备隔离的基线持久化与重启恢复核验
├── agent/               # 放置本地下载的 dw_netd_root_full（已加入 .gitignore）
├── Makefile             # 构建、测试、覆盖率与跨平台编译脚本
└── .github/             # CI 工作流与设备兼容性报告模板
```

---

## 已知限制

- 仅支持 **ARM64 (`arm64-v8a`)** Android 设备。
- Root 仅在当前启动周期有效（`late-load` 加载的 KernelSU 同样仅驻留内存，重启后完全恢复）。
- 漏洞利用包含竞态环节，page-cache 写入可能需要重试，单次执行通常耗时 1–5 分钟。
- `verify` 当前基线覆盖 `/system/bin/iptables`、SELinux、监听端口与标记文件，vendor `.so` 的 page-cache 哈希核验尚在规划中。

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
