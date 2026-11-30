# spawn-cli 是唯一外部集成面，直连 socket 不做

**Status**: accepted

外部应用从 viper 取密的集成面收敛为一条：**spawn `viper-cli`**（三种消费模式，见 [external-integration.md](../external-integration.md)）。vipper 旧设计（socket-access.md §9）曾单列"应用直连 socket API"为模式 1；viper 取消该通道——有插件/源码能力的应用改为在进程内 spawn `viper-cli get`，密钥只进应用内存，安全水位与直连等价。

## Considered Options

- **方案 A：扶正 `viper-vault` 的 channel/wire 为 Rust SDK + 文档**（未选）：Rust 消费者可复用现成库（viper-cli 自身即如此），成本低；但对非 Rust 消费者无效，且一旦公开就要对 wire 协议做版本承诺。
- **方案 B：发布协议规格书，任由各语言重新实现加密通道**（未选）：协议本身不复杂（X25519 + HKDF + AES-GCM 帧），扩展里已有一份 TS 实现可移植；但 viper 侧从此背上协议稳定性承诺与多语言实现的一致性维护，wire 一改即 breaking change——成本比方案 A 高一个数量级，收益只覆盖"spawn 不可接受"的场景。
- **方案 C（选定）：spawn-cli 唯一集成面，cli 命令行契约扶正为稳定接口**：进程 spawn + stdout/exit code 是所有语言的标准库能力，集成成本与语言无关；协议保持内部化，viper 保留随时改动的自由。承诺稳定的只有四条：`get` stdout = 密钥原文逐字节；exit code 语义（0/1/2/127/run 透传）；`VIPER_CLIENT_NAME` 显示名约定；锁定排队与 `--wait` 语义。承诺由 `crates/viper-cli/tests/e2e.rs` 的契约测试锁定。

## Consequences

- 所有外部取密都过同一道闸门：配对、能力矩阵（`get-exposed`）、三态开关、审计——没有第二条需要单独审计的通道。
- wire 协议（帧格式、握手、消息类型）是内部实现，可随时演进；stderr 文案不供机器解析。
- `get` 的 stdout 改为逐字节原样输出（不加尾换行）：PEM 私钥自带尾换行，追加会让两者无法区分。shell 消费面（`$(...)`、`<(...)`）不受影响——命令替换本就剥尾换行。
- **重开直连的触发条件**：出现一个 spawn 模型不可接受的真实消费者（如高频取密的常驻服务）。届时以协议规格书 + 一致性测试向量的形式立项，而非私下对接。
