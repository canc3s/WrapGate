# 安全政策与合规声明 / Security Policy

## 合规与授权使用声明 (Authorized Use Only)

`wrapgate` 仅面向**合法授权的安全研究、自有设备调试与内核防护评估**场景：

- 请仅在**你本人拥有或获得明确书面授权**的测试设备上使用本工具。
- 请勿在主力机或存储重要数据的生产设备上运行提权操作。
- 严禁将本工具用于任何未经授权的入侵、提权或违反当地法律法规的活动。使用者需自行承担一切合规与法律责任。

`wrapgate` is intended strictly for **authorized security research, testing on devices you own, and kernel defense evaluation**. Do not run this tool against devices without explicit authorization, and do not use it on daily-driver or production devices.

## 安全设计原则

- **硬性前置门禁**：`wrapgate root` 在任一阻断项未通过（如 `CONFIG_RANDSTRUCT_NONE` 缺失、非 `arm64-v8a`、内核已修复等）时强制拒绝执行，避免内核内存损坏或设备异常。
- **仅驻留内存**：工具不会修改 Bootloader、刷写分区或持久化修改系统镜像；重启设备即可恢复干净状态，并可通过 `wrapgate verify` 核验。
- **二进制资产分离**：设备端预编译二进制不纳入源码仓库，请仅从官方 GitHub Releases 获取并校验 SHA-256。

## 漏洞与安全问题反馈 (Reporting a Vulnerability)

如果你在 `wrapgate` 的安全门禁逻辑中发现绕过风险、误判问题或其他安全缺陷，请**不要**在公开 Issue 中直接披露利用细节，而是通过 GitHub Security Advisories（私密漏洞报告）联系维护者。我们将在确认后尽快修复并发布说明。
