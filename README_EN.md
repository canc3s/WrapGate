# WrapGate (`wrapgate`)

[中文](README.md) | [English](README_EN.md)

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**One-command DirtyWrap-based temporary root for supported ARM64 Android devices over `adb`, guarded by a strict read-only safety gate.**

`wrapgate` inspects kernel KMI, patch level, `CONFIG_RANDSTRUCT_NONE`, kTLS availability, and SELinux policy before allowing any root attempt. Root stays memory-only, and `wrapgate verify` validates post-reboot clean recovery against a per-device baseline.

> **Disclaimer**: For authorized security research and testing on devices you own only. Do not run on daily-driver or production devices. See [SECURITY.md](SECURITY.md).

---

## Design Principles

1. **Safe before successful.** `wrapgate root` refuses to run while any blocking gate fails. The hardest gate is `CONFIG_RANDSTRUCT_NONE`—without it, writing `selinux_state` would corrupt a randomized kernel struct. Gates are enforced in code, not just documentation.
2. **Transparent & scriptable.** Every command prints exactly what it measured, and supports `--json` for machine-readable output.
3. **Recoverable by construction.** Root is memory-only with no partition or bootloader changes. `wrapgate record` stores per-device baselines (never silently overwriting an existing clean baseline), and `wrapgate verify` checks for residual state after reboot.
4. **Explicitly temporary.** `wrapgate status` always reports `lifetime: until reboot`.

---

## Commands

```text
wrapgate devices             list attached adb devices
wrapgate info                device identity, security facts, and compatibility verdict
wrapgate doctor              run every pre-root safety gate (read-only, safe)
wrapgate record              record the pre-root baseline (recommended before rooting)
wrapgate root                run safety gates, confirm, and grant temporary root
wrapgate status              inspect current root state and lifetime
wrapgate verify              post-reboot clean-state verification
wrapgate version             print build version metadata
```

Common flags:
- `-s, --serial <id>`: target device serial (positional `[serial]` is also supported)
- `--json`: machine-readable JSON output (`devices`, `info`, `doctor`, `status`, `record`, `verify`, `version`)
- `-v, --verbose`: emit debug logs to `stderr` (never pollutes `stdout`)
- `-y, --yes`: skip interactive confirmation in `root`
- `--agent <path>`: override on-device agent binary path in `root` (or set `WRAPGATE_AGENT`)
- `--force`: overwrite an existing baseline in `record`

---

## Build & Setup

### 1. Build the CLI (Zero Third-Party Dependencies)

Requires Go 1.22+ and `adb` in `PATH` (or configured via `WRAPGATE_ADB` / `ADB`).

```bash
git clone <your-repo-url>
cd wrapgate
make build
```

Or directly:

```bash
go build -o wrapgate ./cmd/wrapgate
```

### 2. Obtain the On-Device Agent

To keep the source repository clean, the prebuilt ARM64 ELF agent (`dw_netd_root_full`) is **excluded from Git** and distributed via **GitHub Releases**. After downloading and verifying its SHA-256, provide it via any of:

- Place it at `./agent/dw_netd_root_full` (or next to the `wrapgate` binary)
- Set `export WRAPGATE_AGENT=/path/to/dw_netd_root_full`
- Pass `wrapgate root --agent /path/to/dw_netd_root_full`

---

## Quick Start

```bash
# 1. List attached devices
./wrapgate devices

# 2. Inspect identity, KMI, and compatibility status
./wrapgate info

# 3. Run read-only safety gates
./wrapgate doctor

# 4. Record pre-root clean baseline
./wrapgate record

# 5. Run temporary root (only allowed when all gates pass)
./wrapgate root

# 6. Check current root state (JSON supported)
./wrapgate status --json

# 7. After rebooting, verify clean recovery
./wrapgate verify
```

---

## Safety Gates

| Gate | Severity | Why It Matters |
| --- | --- | --- |
| `adb access` | FAIL | Ensures authorized `adb` shell access |
| `user unlocked` | FAIL | `RUNNING_LOCKED` has no usable `/data/user` |
| `cpu abi` | FAIL | Agent is `arm64-v8a` only; blocks accidental x86/32-bit runs |
| `kernel KMI` | FAIL / WARN | Write primitive requires `splice_to_socket` (>= 6.5); `android15-6.6` tested, `16-6.12` / `17-6.18` warned |
| `kernel patch level` | FAIL | Blocks patched kernels (`>= 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.x`) |
| `CONFIG_MODULES / KPROBES / MODVERSIONS / SELINUX_DEVELOP` | FAIL | Required to load and run the kernel module |
| `CONFIG_MODULE_SIG_FORCE` | FAIL | Unsigned modules are rejected when enforced |
| **`CONFIG_RANDSTRUCT_NONE`** | **FAIL** | **Hard gate**: randomized `selinux_state` would corrupt kernel memory |
| `CONFIG_STATIC_USERMODEHELPER` | WARN | Requires dfroot path override (verified on HyperOS) |
| `tls module` | FAIL | DirtyWrap requires kTLS; passes for both module (`/proc/modules`) and built-in (`CONFIG_TLS=y`) |
| `log buffer` | FAIL | `persist.log.tag=S` disables the libc++ sentry hook |
| `selinux policy` | FAIL | Checks `domain -> crash_dump_exec` and `domain -> system_lib_file` in `plat_sepolicy.cil` |

---

## Verified Devices

Tracked in [internal/compat/devices.json](internal/compat/devices.json):

- **OnePlus CPH2653** (`OP5D55L1`), Android 16, `6.6.144-android15-8` — full chain including the netd re-exec trigger.
- **Xiaomi 24129PN74C** (`dada`), HyperOS `3.0.303.0`, `6.6.77-android15-8` — falls back to LKM usermodehelper path; KernelSU `late-load` provides `su` in `u:r:ksu:s0` with SELinux back to Enforcing; reboot recovery verified.

Unknown devices are reported as `unknown device - treat as experimental`. Contributions are welcome via [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Project Layout

```text
wrapgate/
├── cmd/wrapgate/           # CLI entrypoint, flags, JSON/text rendering, version info
├── internal/
│   ├── adb/             # adb Runner interface & timeout-aware command wrapper
│   ├── compat/          # Embedded verified-device library (devices.json)
│   ├── device/          # Read-only device facts collector & KMI parser
│   ├── probe/           # Read-only pre-root safety gate engine
│   ├── root/            # Agent discovery, deploy, execution, and state inspection
│   └── status/          # Per-device baseline store & post-reboot recovery check
├── agent/               # Local dw_netd_root_full location (gitignored)
├── Makefile             # Build, test, coverage, and cross-compile targets
└── .github/             # CI workflow & device compatibility report template
```

---

## Known Limits

- **ARM64 (`arm64-v8a`) Android only**.
- Root is per-boot only (including KernelSU loaded via `late-load`).
- The exploit has a race component; page-cache writes may retry (typically 1–5 minutes).
- `verify` currently hashes `/system/bin/iptables`; vendor `.so` page-cache hashing is planned.

---

## License

Released under the [MIT License](LICENSE).
