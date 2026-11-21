# 客户端能力矩阵是管理边界，不是安全边界

**Status**: accepted

扩展是 viper 的管理后台（全量读写 + 管理操作），`viper-cli` 只能按条目引用取已暴露记录（get-only，无 list）。这个分层通过**配对 + 能力矩阵**实现：shim 持有专属身份密钥对，配对时经 `viper-cli pairing approve` 带外批准，`clients.json` 绑定「shim 指纹 → `full`」「各 cli 指纹 → `get-exposed`」。

## Considered Options

- **方案 A：manifest `allowed_origins` 钉死 + shim 校验 origin + 按通道授权**（被拒绝）：零配对流程，但本机任何进程都能自己执行 `viper-cli native-shim` 并伪造 origin 参数，连"防误用"都不严密。
- **方案 C：B + 对端进程校验**（暂缓）：core 经 peercred 校验 `/proc/<pid>/exe` 必须是部署路径下的二进制（可选比对配对时记录的 hash）。能挡住"自己起个 shim"的随意滥用，但引入平台相关代码与升级后重新配对的运维摩擦，留作后续加固选项。

## Consequences

- 该分层**不提升对同 UID 恶意进程的防御水位**（其可自起 shim 或 ptrace core），这一点必须写进威胁模型。分层的真实目的是：防误用、给三态开关与令牌提供客户端身份、让审计日志可归因。
- 吊销客户端 = 从 `clients.json` 删除指纹。
