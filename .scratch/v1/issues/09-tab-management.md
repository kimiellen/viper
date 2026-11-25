# 09: tab 管理迁移

**What to build:** 用户的 tab 管理体验保持现状：tab group 快照的保存/恢复/管理全部留在扩展本地 `chrome.storage.local`，不进 vault、不跨设备同步，锁定态照常可用。本票只做 vipper 既有功能的迁移与适配，不改变其语义。演示方式：保存一组 tab → 关闭 → 恢复快照，全程不触碰 core。

**Blocked by:** 05

**Status:** done

- [x] tab group 快照保存/恢复/管理功能迁移自 vipper
- [x] 快照仅存 `chrome.storage.local`，不进 vault、不同步
- [x] 锁定态可用（不依赖 core 解锁状态）—— **修订（2025-11 bug fix）**：groups 视图与书签视图同门控，未解锁先弹解锁界面；快照数据本身仍不依赖 core
- [x] 现有 vipper 行为的回归测试（协议无关，纯扩展本地）
