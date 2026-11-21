# 06: 书签管理：CRUD + 三模板 + socketExposure

**What to build:** 用户在扩展管理页完成书签条目的完整管理：创建/编辑/归档 Bookmark（title、remarks、tags、linkedInfos、URL match 规则 host/exact/prefix）；管理三种记录模板——note（明文）、secret（加密）、ssh-key（私钥加密 + 公钥明文 + comment）；为每条 secret/ssh-key 记录设置 socketExposure 三态（⛔ 默认 / 🔔 每次询问 / ✅ 按客户端指纹白名单）。title 全局唯一（active+archived）、同条目内记录名唯一，写路径强制；自动路径（导入/拦截保存）用序号后缀去重不阻断。锁定态下元数据（标题/URL/标签/备注）保持可搜索可列表。演示方式：管理页全功能操作 + 锁定态搜索验证。

**Blocked by:** 05

**Status:** ready-for-agent

- [ ] Bookmark 完整 CRUD（含归档）与 URL match 规则编辑
- [ ] tags / linkedInfos 管理
- [ ] 三种记录模板的创建/编辑/删除（secret、ssh-key 字段加密存储）
- [ ] socketExposure 三态设置与 ✅ 白名单（按客户端指纹）编辑
- [ ] 唯一性强制：title 全局唯一、同条目记录名唯一；自动路径序号后缀去重
- [ ] 锁定态元数据可搜索/列表（密文字段不可读）
- [ ] 全部写操作经 core 协议落盘（core 唯一写入者）
- [ ] 管理页 UI 测试（协议 mock）+ core 侧集成测试
