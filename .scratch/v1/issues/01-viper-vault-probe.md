# 01: viper-vault 探针：数据模型 + 加密 + 原子落盘

**What to build:** 用户（经库调用）能创建一个 vault：Bookmark 与三种记录模板（note/secret/ssh-key）的数据模型就位；主密码经 Argon2id 派生密钥，敏感字段用 XChaCha20-Poly1305 加密为自描述 `$enc` envelope；整个 vault 确定性序列化（固定键序、bookmarks 按 id 排序、末尾单换行）后经 tmp 文件 → fsync → rename 原子覆盖 → fsync 目录落盘，上一份好版本保留为 `.bak`，`flock` 保证单写入者。演示方式：`cargo test` 中建库 → 加密 → 写盘 → 读回逐字节一致。

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] Bookmark / VaultRecord（note、secret、ssh-key 三模板）/ tags / linkedInfos 数据模型，与 GLOSSARY 术语一致
- [ ] Argon2id（m=64MiB, t=3, p=4）派生 + XChaCha20-Poly1305 字段加密，`{"$enc":"v2",nonce,data}` 自描述 envelope
- [ ] 未修改字段不重新加密（密文稳定，git diff 语义前提）
- [ ] 确定性序列化：相同模型产出逐字节相同的文件
- [ ] 原子写协议：tmp + fsync + rename + dir fsync + `.bak` 保留 + `flock` 单写入者
- [ ] `header.version` / `header.kdf` 文件头结构
- [ ] 密钥与解密值使用 zeroize（库 API 层面）
- [ ] 序列化 → 解析往返恒等的 property test
