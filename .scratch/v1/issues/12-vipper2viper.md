# 12: vipper2viper 迁移工具

**What to build:** vipper 用户用一条命令完成迁移：以 vipper 的全明文导出文件（VaultExport v2 JSON）为输入，整体校验（结构 + 唯一性）通过后，敏感字段用 viper 新主密码派生密钥重新加密，原子写入新 vault；幂等可重跑，重复执行不产生重复条目或状态漂移。独立 bin（共享 viper-vault crate），不污染 viper-cli 子命令。演示方式：golden-file 测试——固定 VaultExport v2 fixture 进，期望 vault.json 出；连跑两次结果不变。

**Blocked by:** 01

**Status:** ready-for-agent

- [ ] 独立 bin `vipper2viper`（同 workspace，共享 viper-vault crate）
- [ ] 读取并校验 VaultExport v2（结构 + 唯一性，铁律三：失败不写一字节）
- [ ] 敏感字段用新主密码派生密钥重新加密（$enc envelope）
- [ ] 幂等：重复执行结果不变
- [ ] golden-file 测试：固定 fixture → 期望输出；无效 fixture → 拒绝且零写入
- [ ] 迁移事件可审计（至少 stderr/日志明确报告迁移条目数）
