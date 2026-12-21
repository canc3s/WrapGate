# 贡献指南 (Contributing)

感谢你关注并参与 `wrapgate` 项目！无论是提交新机型的实测兼容记录、完善前置安全门禁，还是改进 CLI 体验，我们都非常欢迎。

## 1. 贡献已验证设备记录

`wrapgate` 的设备兼容性库位于 [internal/compat/devices.json](internal/compat/devices.json)。

提交新机型前，请按以下步骤验证：
1. 在未提权的干净状态下执行 `wrapgate info`、`wrapgate doctor` 和 `wrapgate record`。
2. 确认所有阻断级安全门禁均为 `PASS`。
3. 如进行了实测，请务必在重启设备后运行 `wrapgate verify` 确认恢复至干净状态。
4. 通过 Issue 模板（设备兼容性报告）提交实测输出，或直接修改 `internal/compat/devices.json` 发起 Pull Request。

记录示例：

```json
{
  "model": "24129PN74C",
  "device": "dada",
  "build": "OS3.0.303.0.WOCCNXM",
  "kernel": "6.6.77-android15-8-gf9a1d4bd8353-abogki440974771-4k",
  "kmi": "android15-6.6",
  "status": "verified",
  "note": "简明描述触发路径、最终 Root 形态与重启恢复验证结果。",
  "verified": "2026-12-21"
}
```

## 2. 开发与测试

环境要求：Go 1.22+。

```bash
# 格式化代码
make fmt

# 静态检查
make vet

# 运行带竞态检测的单元测试与覆盖率统计
make coverage

# 构建本地二进制
make build
```

## 3. 设计约束

- **安全优先于成功**：任何新门禁必须实现为代码校验（`internal/probe`），不可仅靠文档提醒；严禁绕过 `CONFIG_RANDSTRUCT_NONE` 等硬性安全检查。
- **保持零第三方依赖**：核心 CLI 尽量仅使用 Go 标准库，确保跨平台编译简洁可靠。
- **测试覆盖**：新增功能与 Bug 修复需同步补充单元测试，所有 `internal/*` 逻辑通过 `adb.Runner` 接口解耦测试，不依赖真机环境。
- **不提交大体积二进制**：请勿将编译产物 `wrapgate` 或设备端二进制 `agent/dw_netd_root_full` 提交至 Git 仓库。

## 4. 提交信息规范

遵循 Conventional Commits 风格，推荐使用中文清晰描述改动：

- `feat: 新增 xxx 功能`
- `fix: 修复 xxx 问题`
- `refactor: 重构 xxx 模块`
- `test: 补充 xxx 单元测试`
- `docs: 更新文档`
