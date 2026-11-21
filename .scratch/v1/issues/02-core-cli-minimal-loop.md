# 02: core + cli 最小取密闭环

**What to build:** 用户启动 viper-core daemon（UDS，0600 + peercred 校验 `$peer.hello` 自报 pid），用 viper-cli 走完最小闭环：创建主密码建库 → 解锁 → 存入一条 secret 记录 → 按条目引用 `<bookmark-id>/<record-name>` `get` 取回 → 落锁后同一请求被拒绝（本票暂不要求排队语义）。cli 与 core 间为 X25519 长期身份 + ephemeral 交换 → HKDF-SHA256 → AES-GCM-256 会话加密，AAD 绑定防重放。本票尚无配对：所有本地客户端临时视为受信（03 收紧）。演示方式：真 daemon + 真 cli 在临时 socket 上端到端跑通。

**Blocked by:** 01

**Status:** ready-for-agent

- [ ] viper-core 常驻 daemon，监听 UDS（0600），peercred/`/proc` 校验同 UID
- [ ] wire 加密：X25519 身份密钥对（私钥 0600）+ ephemeral X25519 → HKDF-SHA256 → AES-GCM-256，AAD 绑定 `{id, session}`
- [ ] 协议消息为 viper-vault 中的 serde 类型（建库/解锁/落锁/put secret/get by 条目引用）
- [ ] 内存模型为运行时真源，文件为快照；密钥仅内存、mlock、锁定即清零
- [ ] 条目引用 `<bookmark-id>/<record-name>` 解析（不用可变 title）
- [ ] viper-cli 子命令：建库（创建主密码）、unlock、lock、get
- [ ] 锁定态 get 返回明确拒绝（排队语义在 07）
- [ ] 集成测试：spawn 真 core，走完整生命周期
