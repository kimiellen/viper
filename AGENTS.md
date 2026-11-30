# viper 仓库约定

个人密码与私密信息管理系统（严格单用户、个人多设备自用），`viper-core` 是唯一信任锚点。

## 权威文档（改代码前先读相关章节）

- 设计定稿：[DESIGN.md](DESIGN.md)（与代码冲突时以它为准并上报漂移）
- 术语：[GLOSSARY.md](GLOSSARY.md)（唯一权威）
- 关键取舍：[docs/adr/](docs/adr/)
- v1 验收标准与测试哲学：[docs/specs/v1.md](docs/specs/v1.md)
- 外部应用接入（消费模式）：[docs/external-integration.md](docs/external-integration.md)

## 沟通与提交

- 会话沟通用中文；代码、标识符、注释用英文（可嵌入中文领域术语）。例外：`extension/` 是 vipper 移植代码，沿用其既有中文注释风格——新写注释跟随所在文件的既有语言。
- commit message：Conventional Commits 前缀 + 中文描述；一个 commit 只做一件事。

## 构建与检查

- **沙箱中 `~/.cargo` 只读**：所有 cargo 命令前加 `export CARGO_HOME=$PWD/.cargo-home`（该目录已 gitignore）。不设这个变量，第一条 cargo 命令必然失败。
- 全量检查：`cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`。
- pre-commit 门禁在 [.githooks/](.githooks/)，首次克隆后启用：`git config core.hooksPath .githooks`。
- 编码标准（reviewer 在 code-review 时执行）：[CODING_STANDARDS.md](CODING_STANDARDS.md)。
- extension/（TS/WXT/MV3）：`pnpm --dir extension test`（vitest）。
