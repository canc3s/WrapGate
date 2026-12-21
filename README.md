# WrapGate (`wrapgate`)

[中文](README.md) | [English](README_EN.md)

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**带“安全体检”的 Android 临时 Root 工具——无需解锁 Bootloader，不改系统分区，重启手机即可恢复原样。**

基于 DirtyWrap 原理构建，在执行任何敏感操作前，先通过一套严格的**只读安全门禁**替你全面体检（架构、内核版本、补丁状态、内核结构体随机化、SELinux 策略等）；只要有一项不安全就会自动拒绝执行，避免盲目操作导致变砖或内核崩溃。

> **使用须知**：请仅在**自己拥有或获得明确授权的测试机**上使用，切勿在存放重要数据的主力机上运行。详见 [SECURITY.md](SECURITY.md)。

---

## WrapGate 和传统 Root（解 BL / 刷面具）有什么不同？

| 对比项 | 传统 Root（解 BL + 刷入 Boot） | WrapGate（纯内存临时 Root） |
| --- | --- | --- |
| 是否需要解锁 Bootloader | 需要（通常会清空手机全部数据） | **不需要**（保持 Bootloader 锁定） |
| 是否修改系统分区 / 镜像 | 会永久修改分区 | **不会**，一切仅驻留内存 |
| 用完怎么还原 | 需要刷回原厂镜像甚至重新上锁 | **直接重启手机即可完全恢复** |
| 风险控制 | 依赖用户自行核对 ROM/内核版本 | **内置 16 项只读安全体检**，不合规直接拒绝 |
| 适用场景 | 长期日常使用 Root | 临时调试、抓包、安全研究、应急取证 |

---

## 零基础保姆级上手指南（5 分钟搞定）

### 第 0 步：准备工作

1. **手机端开启「USB 调试」**：
   - 打开手机「设置 → 关于手机」，连续点击「版本号 / OS 版本」7 次开启开发者模式；
   - 进入「开发者选项」，打开 **USB 调试**；
   - 用数据线连上电脑，解锁屏幕，在弹出的「允许 USB 调试」窗口点击 **允许**。
2. **电脑端安装 `adb`**：
   - **macOS**：`brew install android-platform-tools`
   - **Windows / Linux**：下载官方 [Android SDK Platform Tools](https://developer.android.com/tools/releases/platform-tools) 并解压到 `PATH`（或通过环境变量 `WRAPGATE_ADB` 指定 `adb` 路径）。
3. **获取 `wrapgate` 与设备端组件 `dw_netd_root_full`**：
   - 方式 A（推荐，直接编译）：需要 Go 1.22+
     ```bash
     git clone https://github.com/canc3s/WrapGate.git
     cd WrapGate
     make build
     ```
   - 方式 B（下载预编译包）：从 [GitHub Releases](https://github.com/canc3s/WrapGate/releases) 下载对应系统的 `wrapgate` 可执行文件。
   - **获取设备端组件**：为保持源码仓库轻量化，设备端二进制 `dw_netd_root_full`（ARM64 ELF）通过 **GitHub Releases** 分发。下载后按如下目录摆放即可：
     ```text
     WrapGate/
     ├── wrapgate                  # 电脑端命令行程序
     └── agent/
         └── dw_netd_root_full     # 从 Releases 下载的设备端组件
     ```
     > 也可以放在任意路径，通过 `export WRAPGATE_AGENT=/路径/dw_netd_root_full` 或 `wrapgate root --agent /路径/dw_netd_root_full` 指定。

---

### 第 1 步：检查连接与安全体检（完全只读，零风险）

```bash
# 1. 确认电脑已识别到手机（状态应为 device）
./wrapgate devices

# 2. 查看手机型号、内核版本，以及是否在已验证列表内
./wrapgate info

# 3. 运行前置安全体检（纯只读检查，绝不修改手机任何状态）
./wrapgate doctor
```

体检结果怎么看？
- `[PASS]`：通过。
- `[WARN]`：提示性警告（例如 HyperOS 的 `static usermodehelper`），**不影响继续执行**。
- `[FAIL]`：阻断项。只要出现任意 `[FAIL]`，`wrapgate root` 都会自动拒绝执行，以保护手机安全。

---

### 第 2 步：一键获取临时 Root

当 `wrapgate doctor` 显示所有关键门禁通过后，运行：

```bash
./wrapgate root
```

程序会先展示风险确认，输入 `y` 回车后自动完成「记录恢复基线 → 推送组件 → 执行提权 → 校验结果」四个步骤（整个过程约 **1–5 分钟**）。

> **重要提示（请务必阅读）**：  
> 执行过程中，手机屏幕**可能会黑屏、重新播放开机动画或退回到锁屏界面**。  
> 这是 DirtyWrap 临时覆写内存中 `liblog.so` 缓存时引发的 **Android 用户态软重启**，**属于正常现象，绝不是变砖或内核崩溃！** 请保持数据线连接并耐心等待命令自然结束，不要中途拔线。

---

### 第 3 步：使用 Root 与查看状态

看到成功提示后，即可直接使用 Root：

```bash
# 进入 Root Shell（KernelSU 路径，SELinux 已自动恢复 Enforcing）
adb shell su

# 随时查看当前 Root 状态与生命周期
./wrapgate status
```

---

### 第 4 步：用完重启并确认完全恢复干净

```bash
# 1. 正常重启手机（清空全部内存态修改）
adb reboot

# 2. 手机开机并解锁屏幕后，运行恢复核验
./wrapgate verify
```

看到 `RESULT: 设备已完全恢复至干净的锁定状态。` 即证明手机已与操作前完全一致。

---

## 常见问题（FAQ）

<details>
<summary><b>Q1：跑 <code>wrapgate root</code> 时手机突然黑屏播开机动画/回锁屏，是不是变砖了？</b></summary>

**不是变砖，也不是硬件重启！**
利用链路在短时间内覆写了内存中 `liblog.so` 的 page cache，导致部分系统服务临时链接失败并触发 Android `init` 做了一次**用户态软重启（Zygote/SystemServer 重启）**，内核本身并没有崩溃。等几十秒命令跑完后，运行 `./wrapgate status` 往往就能看到 `KernelSU su available` 已经成功就绪。
</details>

<details>
<summary><b>Q2：会清空手机数据吗？会影响保修或微信/支付宝指纹吗？</b></summary>

WrapGate **不解锁 Bootloader、不刷写任何系统或用户分区**，所有变更仅存在于内存中，不会清空数据。使用完毕正常重启手机即可完全恢复。但出于安全习惯，仍强烈建议仅在测试机上使用。
</details>

<details>
<summary><b>Q3：为什么 <code>wrapgate doctor</code> 报 <code>[FAIL]</code> 不让我继续？能强行跳过吗？</b></summary>

**不能强行跳过**，这正是 WrapGate 的核心价值。例如缺少 `CONFIG_RANDSTRUCT_NONE` 时强行写入内核结构体会导致内核内存损坏，内核版本已修补（如 `6.6.165+`）时强行运行只会白白重试失败。遇到阻断项说明当前系统版本不适用本工具。
</details>

<details>
<summary><b>Q4：提示找不到 <code>adb</code>、设备 <code>unauthorized</code> 或 <code>RUNNING_LOCKED</code> 怎么办？</b></summary>

- **找不到 `adb`**：按「第 0 步」安装 Android Platform Tools，或设置 `export WRAPGATE_ADB=/你的adb路径`。
- **`unauthorized`**：解锁手机屏幕，勾选并点击「始终允许这台计算机进行 USB 调试」，重新插拔数据线。
- **`RUNNING_LOCKED`**：手机刚重启还未输入锁屏密码，先在手机上解锁进入桌面后再运行命令。
</details>

<details>
<summary><b>Q5：手机重启之后 Root 没了正常吗？</b></summary>

**完全正常，设计如此。** 包括通过 `late-load` 加载的 KernelSU 在内，全部能力仅在当前这次开机周期内有效；重启即恢复原厂干净状态。
</details>

<details>
<summary><b>Q6：等了 5 分钟提示失败了怎么办？</b></summary>

DirtyWrap 包含内核竞态环节，极少数情况下单次可能未命中。请先执行 `adb reboot` 重启手机，开机解锁后运行 `./wrapgate verify` 确认系统干净，再重新尝试；若多次失败，欢迎通过 [设备兼容性报告模板](.github/ISSUE_TEMPLATE/device_report.yml) 反馈你的 `wrapgate info` 和 `wrapgate doctor` 输出。
</details>

---

## 进阶用法与命令参考

```text
wrapgate devices             列出已连接的 Android 设备
wrapgate info                输出设备身份、安全状态与兼容性判定
wrapgate doctor              运行全部前置安全门禁检查（只读、安全）
wrapgate record              手动记录提权前基线（root 时也会自动记录）
wrapgate root                通过安全体检后触发纯内存临时 Root
wrapgate status              查看当前 Root 状态与生命周期
wrapgate verify              重启后干净状态核验
wrapgate version             显示构建版本信息
```

常用参数（适合脚本与多设备场景）：
- `-s, --serial <id>`：多台手机同时连接时指定序列号（也兼容直接写在命令后）
- `--json`：输出标准 JSON（支持 `devices` / `info` / `doctor` / `status` / `record` / `verify` / `version`）
- `-v, --verbose`：输出调试日志到 `stderr`（不污染 `stdout`）
- `-y, --yes`：`root` 命令跳过交互确认提示
- `--agent <path>`：`root` 命令显式指定 `dw_netd_root_full` 路径（或设置 `WRAPGATE_AGENT`）
- `--force`：`record` 命令强制覆盖该设备已有基线

---

## 前置安全门禁清单

| 门禁项 | 级别 | 作用与原因 |
| --- | --- | --- |
| `adb access` | FAIL | 验证设备已授权且 shell 可用 |
| `user unlocked` | FAIL | `RUNNING_LOCKED` 状态下 `/data/user` 不可用 |
| `cpu abi` | FAIL | 设备端组件仅支持 `arm64-v8a`，防止在 x86/32 位环境误执行 |
| `kernel KMI` | FAIL / WARN | 写入原语依赖 `splice_to_socket`（>= 6.5）；`android15-6.6` 已实测，`16-6.12` / `17-6.18` 为警告 |
| `kernel patch level` | FAIL | 阻断已修复 DirtyWrap 的内核版本（`>= 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.x`） |
| `CONFIG_MODULES / KPROBES / MODVERSIONS / SELINUX_DEVELOP` | FAIL | 缺少任一内核配置会导致模块无法加载或提权失败 |
| `CONFIG_MODULE_SIG_FORCE` | FAIL | 开启强制模块签名校验时会拒绝未签名模块 |
| **`CONFIG_RANDSTRUCT_NONE`** | **FAIL** | **硬性安全门禁**：结构体随机化会导致写 `selinux_state` 破坏内核内存 |
| `CONFIG_STATIC_USERMODEHELPER` | WARN | 开启后需要走 dfroot 路径覆盖（已在 HyperOS 实测通过） |
| `tls module` | FAIL | 依赖 kTLS，兼容模块加载（`/proc/modules`）与内建（`CONFIG_TLS=y`） |
| `log buffer` | FAIL | `persist.log.tag=S` 会禁用 libc++ sentry hook |
| `selinux policy` | FAIL | 验证 `plat_sepolicy.cil` 存在 `domain -> crash_dump_exec` 与 `domain -> system_lib_file` |

---

## 已验证设备

已验证记录维护在 [internal/compat/devices.json](internal/compat/devices.json)：

- **OnePlus CPH2653**（`OP5D55L1`），Android 16，`6.6.144-android15-8`：完整链路通过（含 netd re-exec 触发器）。
- **Xiaomi 24129PN74C**（`dada`），HyperOS `3.0.303.0`，`6.6.77-android15-8`：自动回退至 LKM usermodehelper 路径，KernelSU `late-load` 成功提供 `u:r:ksu:s0` 的 `su` 且 SELinux 恢复 Enforcing，已通过重启恢复验证。

欢迎参考 [CONTRIBUTING.md](CONTRIBUTING.md) 提交你的机型实测报告！

---

## 项目架构

```text
WrapGate/
├── cmd/wrapgate/        # CLI 入口、新手引导、参数解析、JSON/文本渲染
├── internal/
│   ├── adb/             # adb Runner 接口与带超时的命令封装
│   ├── compat/          # 内嵌已验证设备库 (devices.json) 与分级匹配
│   ├── device/          # 设备属性与运行时安全事实只读采集、KMI 解析
│   ├── probe/           # 只读前置安全门禁引擎
│   ├── root/            # 组件定位、推送、执行与 Root 状态探测
│   └── status/          # 按设备隔离的基线持久化与重启恢复核验
├── agent/               # 放置本地下载的 dw_netd_root_full（已加入 .gitignore）
├── Makefile             # 构建、测试、覆盖率与跨平台编译脚本
└── .github/             # CI 工作流与设备兼容性报告模板
```

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
