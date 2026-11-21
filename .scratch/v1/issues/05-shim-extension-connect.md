# 05: shim + 扩展最小连接：解锁/落锁

**What to build:** 用户在浏览器里打开扩展（vipper 扩展迁入的骨架），Chrome 经 native messaging 拉起 `viper-cli native-shim`，shim 作为愚蠢管道在 stdio 帧与 UDS 帧之间原样转发。manifest 的 `allowed_origins` 钉死固定扩展 ID。扩展经 shim 完成：配对（shim 专属身份获 full 能力，批准动作为部署期的 `pairing approve`）、首跑无 vault 时创建主密码、输入主密码解锁、锁定按钮落锁、`chrome.idle` 检测到系统 locked 时通知 core 落锁、界面正确显示锁定/解锁状态（锁定态元数据仍可读）。演示方式：真 Chrome + 真 shim + 真 core，从创建密码到锁屏自动落锁全链路。

**Blocked by:** 03

**Status:** ready-for-agent

- [ ] native messaging manifest 注册，`allowed_origins` 钉死固定扩展 ID（沿用 vipper M40 固定 manifest key 方案）
- [ ] `viper-cli native-shim`：stdio 帧 ↔ UDS 帧同构原样转发，不持有密钥、不做决策
- [ ] shim 持专属身份密钥对，配对获 full 能力（clients.json）
- [ ] 扩展（vipper 迁入骨架）经 shim 连 core：配对握手、创建主密码（首跑）、解锁、落锁
- [ ] 锁定按钮 + `chrome.idle` locked 检测通知 core 落锁（v1 过渡方案）
- [ ] 锁定/解锁状态在扩展 UI 正确呈现；锁定态搜索/列表可用
- [ ] TS 侧协议消息类型手工镜像 serde 类型（不上 codegen）
- [ ] 扩展契约测试：协议 mock 跑通解锁/落锁流程
