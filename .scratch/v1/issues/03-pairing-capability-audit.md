# 03: 配对 + 能力矩阵 + 审计日志

**What to build:** 用户能显式控制"谁能连 core"：任何新客户端首次连接只登记公钥指纹并处于"待批准"，拿不到任何数据；用户执行 `viper-cli pairing approve <fingerprint>` 带外批准后该客户端才可用。`clients.json` 绑定指纹 → 能力：shim 专属身份 = `full`，其余 cli 客户端 = `get-exposed`（只能按条目引用 get，无 list/遍历）。删除指纹即吊销。每次 secret 读取（客户端指纹、条目引用、时间、结果）写入 append-only 的 `audit.log`，滚动截断 1000 条。审计与配对状态存 core 数据目录本地文件，不进 vault、不同步。演示方式：未配对客户端被拒 → approve 后放行 → 审计出现对应记录 → 吊销后再次被拒。

**Blocked by:** 02

**Status:** ready-for-agent

- [ ] 首次连接登记指纹 + 用户命名，状态"待批准"，待批准状态拒绝一切数据请求
- [ ] `viper-cli pairing approve <fingerprint>` 带外批准；`clients.json` 持久化
- [ ] 能力矩阵：shim 专属身份 = full；其余 = get-exposed（get-only，无 list）
- [ ] 吊销 = 删除指纹，立即生效
- [ ] `audit.log`：每次 secret 读取记录（指纹、条目引用、时间、结果），append-only，滚动 1000 条
- [ ] 审计/配对/令牌状态为数据目录本地文件，不进 vault.json、不进 git 同步
- [ ] 集成测试覆盖：未配对拒绝 → 批准放行 → 审计可查 → 吊销拒绝
