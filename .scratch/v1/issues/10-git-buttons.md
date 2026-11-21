# 10: git 按钮：init / remote / commit / pull / push

**What to build:** 用户在扩展里手动控制 vault 的 git 同步（ADR-0002）：设置页填写远程地址（core 执行 `git remote add origin`）；「初始化本地仓库」按钮（`git init -b main`）；「本地提交」按钮（输入 commit message，提交当前工作树）；「拉取」「推送」按钮（`git pull` / `git push` 直通）。置灰逻辑：未 init 时提交置灰，未配远程时拉取/推送置灰。无 git 配置时 vault 功能完全不受影响。viper 不处理任何 git 逻辑——分叉、冲突、push 被拒的结果原样呈现给用户自行解决。演示方式：两台机器（或两个数据目录）经远程仓库完成一轮 commit → push → pull。

**Blocked by:** 05

**Status:** ready-for-agent

- [ ] 「初始化本地仓库」按钮（core 在数据目录执行 git init -b main）
- [ ] 设置页远程地址配置（git remote add origin）
- [ ] 「本地提交」按钮：用户输入 commit message，提交工作树
- [ ] 「拉取」「推送」按钮：git pull / git push 直通，输出原样呈现
- [ ] 置灰逻辑：未 init 禁提交；未配远程禁拉取/推送
- [ ] 无 git 时 vault 全部功能不受影响
- [ ] 无任何自动 commit/pull/push/合并逻辑（代码评审红线）
- [ ] 测试：按钮触发正确 git 命令 + 置灰状态（core 侧 mock git 可注入）
