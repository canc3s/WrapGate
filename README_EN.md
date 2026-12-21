# WrapGate (`wrapgate`)

[中文](README.md) | [English](README_EN.md)

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**A safety-gated, memory-only temporary root CLI for ARM64 Android devices over `adb`—no bootloader unlock, no partition edits, reboot to restore.**

Built on DirtyWrap, `wrapgate` runs a strict **read-only safety check** (CPU ABI, kernel KMI, patch level, `CONFIG_RANDSTRUCT_NONE`, kTLS, SELinux policy) before allowing any root attempt. If any blocking gate fails, it refuses to run to keep your device safe.

> **Disclaimer**: Intended strictly for authorized security research and testing on devices you own. Do not run on daily-driver or production devices. See [SECURITY.md](SECURITY.md).

---

## How Is WrapGate Different from Traditional Root?

| Aspect | Traditional Root (Unlock BL + Flash Boot) | WrapGate (Memory-Only Temporary Root) |
| --- | --- | --- |
| Bootloader Unlock | Required (usually wipes all user data) | **Not required** (keeps bootloader locked) |
| System Partition Edits | Permanent partition modifications | **None** — everything stays in RAM |
| How to Undo | Reflash stock images / relock BL | **Simply reboot the device** |
| Safety Guardrails | Manual kernel/ROM compatibility checks | **16 read-only safety gates** enforced in code |
| Best For | Daily persistent root | Temporary debugging, research, forensics |

---

## Beginner Step-by-Step Guide (5 Minutes)

### Step 0: Prerequisites

1. **Enable USB Debugging on your phone**:
   - Open `Settings -> About phone` and tap `Build number` 7 times to enable Developer Options.
   - Open `Developer options` and enable **USB debugging**.
   - Connect via USB cable, unlock your screen, and tap **Allow** on the USB debugging prompt.
2. **Install `adb` on your computer**:
   - **macOS**: `brew install android-platform-tools`
   - **Windows / Linux**: Download [Android SDK Platform Tools](https://developer.android.com/tools/releases/platform-tools) and add it to `PATH` (or set `WRAPGATE_ADB`).
3. **Get `wrapgate` and the on-device agent (`dw_netd_root_full`)**:
   - Build from source (Go 1.22+, zero third-party dependencies):
     ```bash
     git clone https://github.com/canc3s/WrapGate.git
     cd WrapGate
     make build
     ```
   - Or download prebuilt binaries from [GitHub Releases](https://github.com/canc3s/WrapGate/releases).
   - **On-device agent**: `dw_netd_root_full` (ARM64 ELF) is distributed via GitHub Releases rather than committed to Git. Place it in `./agent/`:
     ```text
     WrapGate/
     ├── wrapgate
     └── agent/
         └── dw_netd_root_full
     ```
     > Alternatively, set `export WRAPGATE_AGENT=/path/to/dw_netd_root_full` or pass `--agent /path/to/dw_netd_root_full`.

---

### Step 1: Check Connection & Run Safety Gates (100% Read-Only)

```bash
# 1. Verify your phone is connected and authorized (state should be "device")
./wrapgate devices

# 2. Check model, kernel version, and verified-device status
./wrapgate info

# 3. Run all read-only preflight safety gates (never modifies the device)
./wrapgate doctor
```

Reading the results:
- `[PASS]` — safe.
- `[WARN]` — advisory notice (e.g. `static usermodehelper` on HyperOS); **does not block execution**.
- `[FAIL]` — blocking issue; `wrapgate root` will refuse to proceed to protect your device.

---

### Step 2: Grant Temporary Root

Once `wrapgate doctor` passes:

```bash
./wrapgate root
```

Review the prompt, type `y`, and wait **1–5 minutes** while WrapGate records a baseline, deploys the agent, runs the chain, and verifies the result.

> **Important Notice**:  
> During execution, your phone screen **may go black, replay the boot animation, or return to the lock screen**.  
> This is a **userspace soft reboot** (Zygote/SystemServer restart) caused by DirtyWrap temporarily patching `liblog.so` in page cache—**it is normal and NOT a brick or kernel panic**. Keep the USB cable connected and let the command finish.

---

### Step 3: Use Root & Check Status

```bash
# Open a root shell (KernelSU path, SELinux restored to Enforcing)
adb shell su

# Inspect current root state and lifetime
./wrapgate status
```

---

### Step 4: Reboot & Verify Clean Recovery

```bash
# 1. Reboot to clear all in-memory changes
adb reboot

# 2. After unlocking the screen, verify the device is clean
./wrapgate verify
```

---

## FAQ

<details>
<summary><b>Q1: My phone played the boot animation / went back to the lock screen during <code>wrapgate root</code>. Did it brick?</b></summary>

**No!** The kernel did not crash. While `liblog.so` is patched in memory during the DirtyWrap window, some userspace services restart, triggering an Android userspace soft reboot. Wait for the command to finish and run `./wrapgate status`—root is typically already live.
</details>

<details>
<summary><b>Q2: Will this wipe my data or unlock my bootloader?</b></summary>

No. WrapGate keeps the bootloader locked and makes zero persistent partition edits. Rebooting restores the device cleanly. Still, only use it on dedicated test devices.
</details>

<details>
<summary><b>Q3: Why does <code>wrapgate doctor</code> block me on <code>[FAIL]</code>?</b></summary>

Safety gates exist to prevent kernel memory corruption (e.g. when `CONFIG_RANDSTRUCT_NONE` is missing) or guaranteed failures (e.g. patched kernels `>= 6.6.165`). Blocking gates are intentionally non-bypassable.
</details>

<details>
<summary><b>Q4: Root disappeared after a reboot—is that expected?</b></summary>

**Yes.** Root (including KernelSU loaded via `late-load`) is strictly per-boot and memory-only by design.
</details>

---

## Command Reference & Flags

```text
wrapgate devices             list attached adb devices
wrapgate info                device identity, security facts, and compatibility verdict
wrapgate doctor              run every pre-root safety gate (read-only, safe)
wrapgate record              record pre-root baseline manually (also done automatically by root)
wrapgate root                run safety gates, confirm, and grant temporary root
wrapgate status              inspect current root state and lifetime
wrapgate verify              post-reboot clean-state verification
wrapgate version             print build version metadata
```

Common flags:
- `-s, --serial <id>`: target device serial (positional `[serial]` also works)
- `--json`: machine-readable JSON output (`devices`, `info`, `doctor`, `status`, `record`, `verify`, `version`)
- `-v, --verbose`: emit debug logs to `stderr`
- `-y, --yes`: skip interactive confirmation in `root`
- `--agent <path>`: override agent binary path (or set `WRAPGATE_AGENT`)
- `--force`: overwrite an existing baseline in `record`

---

## Safety Gates

| Gate | Severity | Why It Matters |
| --- | --- | --- |
| `adb access` | FAIL | Ensures authorized `adb` shell access |
| `user unlocked` | FAIL | `RUNNING_LOCKED` has no usable `/data/user` |
| `cpu abi` | FAIL | Agent is `arm64-v8a` only |
| `kernel KMI` | FAIL / WARN | Write primitive requires `splice_to_socket` (>= 6.5); `android15-6.6` tested, `16-6.12` / `17-6.18` warned |
| `kernel patch level` | FAIL | Blocks patched kernels (`>= 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.x`) |
| `CONFIG_MODULES / KPROBES / MODVERSIONS / SELINUX_DEVELOP` | FAIL | Required to load and run the kernel module |
| `CONFIG_MODULE_SIG_FORCE` | FAIL | Unsigned modules are rejected when enforced |
| **`CONFIG_RANDSTRUCT_NONE`** | **FAIL** | **Hard gate**: randomized `selinux_state` would corrupt kernel memory |
| `CONFIG_STATIC_USERMODEHELPER` | WARN | Requires dfroot path override (verified on HyperOS) |
| `tls module` | FAIL | DirtyWrap requires kTLS (supports both module and `CONFIG_TLS=y`) |
| `log buffer` | FAIL | `persist.log.tag=S` disables the libc++ sentry hook |
| `selinux policy` | FAIL | Checks `domain -> crash_dump_exec` and `domain -> system_lib_file` in `plat_sepolicy.cil` |

---

## Verified Devices

Tracked in [internal/compat/devices.json](internal/compat/devices.json):

- **OnePlus CPH2653** (`OP5D55L1`), Android 16, `6.6.144-android15-8` — full chain including the netd re-exec trigger.
- **Xiaomi 24129PN74C** (`dada`), HyperOS `3.0.303.0`, `6.6.77-android15-8` — falls back to LKM usermodehelper path; KernelSU `late-load` provides `su` in `u:r:ksu:s0` with SELinux back to Enforcing; reboot recovery verified.

Contributions are welcome via [CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

Released under the [MIT License](LICENSE).
