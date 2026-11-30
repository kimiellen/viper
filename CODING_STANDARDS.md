# viper 编码标准

reviewer agent 在 code-review 时执行的标准。机械性问题全部交给工具（clippy `-D warnings` + [.githooks/](.githooks/) pre-commit 门禁），本文件只收**判断性规则**。

## 注释

- 注释只引用**耐久产物**：spec story 编号（docs/specs/v1.md）、DESIGN.md 章节、ADR 编号、文档文件路径。不引用会话产物——质询 Q 编号、日期戳、"某轮共识"这类读者无法回溯的东西。
- 注释解释 why（取舍、红线、指向权威文档），不复述 what。

## 错误信息

- 错误信息要 actionable 且自带上下文：指明是哪个 VAR、哪个条目引用、哪个文件，并保留底层根因（例：`-e MY_KEY=<ref>: no bookmark ...`，而不是孤零零一句 "fetch failed"）。

## 测试

- 测试哲学以 docs/specs/v1.md "Testing Decisions" 为准：只在两个批准 seam 上断言外部可观测行为，不探内部结构。
- 断言失败信息要 actionable（打印实际输出/错误，而不是裸 `assert!(ok)`）。

## 文档

- 交付里程碑（版本状态变化、范围切分完成）必须同步权威文档头部的状态行（DESIGN.md 的"状态"、spec 的 Status 字段）——reviewer 在 code-review 时检查状态与实际进度是否一致。
