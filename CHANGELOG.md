# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added
- 新增 `--json` 机器可读输出模式，支持 `devices` / `info` / `doctor` / `status` / `record` / `verify` / `version`。
- 新增 `-s/--serial`、`-v/--verbose`、`-y/--yes`、`--force`、`--agent` 与 `version` 子命令及 ldflags 版本注入。
- 新增 `cpu abi`（`arm64-v8a`）前置安全门禁与 `CONFIG_TLS=y` 内建 kTLS 兼容检测。
- 抽象 `adb.Runner` 接口并补齐全部核心包与 CLI 的单元测试（支持 `-race` 检测）。
- 新增开源工程配套：`LICENSE` (MIT)、`.gitignore`、`Makefile`、GitHub Actions CI、设备报告 Issue 模板、`CONTRIBUTING.md`、`SECURITY.md` 与中英文双语 README。

### Fixed
- 修复 `probe.ParseKernelConfig` 未正确去除 `# CONFIG_XXX is not set` 注释前缀的 Bug。
- 将项目正式命名为 **WrapGate**（`wrapgate`），同步更新模块路径、CLI 命令与环境变量（`WRAPGATE_ADB` / `WRAPGATE_AGENT`）。
- 修复 `adb.Client.Timeout` 未通过 `exec.CommandContext` 生效的问题，并支持 `WRAPGATE_ADB` / `ADB` 环境变量。
- 修复 `probe` 中 `plat_sepolicy.cil` 规则缺失时因 `grep -c` 退出码 1 被误降级为 `WARN` 的问题。
- 修复 `status.Record` 覆写已有基线与多设备共用单一 `baseline.json` 的问题，改为按设备序列号隔离存储且默认拒绝覆盖。
- 修复 `status.Check` 与 `root.Inspect` 在非 root 权限读取 `/proc/modules` 时的状态误判与静默丢行问题。
- 清理 `internal/root/root.go` 中的冗余导入与占位变量。
