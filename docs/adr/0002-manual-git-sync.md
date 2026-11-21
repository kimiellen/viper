# git 同步全手动，viper 不处理任何 git 逻辑

**Status**: accepted

vault 的 git 同步没有任何自动成分：不自动 commit、不自动 pull、不自动 push、不做语义合并。扩展只提供三个极客便捷按钮——本地提交（用户输入 commit message）、拉取、推送——它们就是 `git commit` / `git pull` / `git push` 的直接封装。一切 git 层面的问题（分叉、冲突、push 被拒）由用户自行负责，viper 不检测、不介入、不修复。

配套约定：

- 写入入口只有扩展一个、core 是唯一写入者，因此**单 main 分支**即可，不使用 worktree 或多分支。
- git 是可选项：未 `git init` 时「本地提交」置灰；未配置远程时「拉取/推送」置灰；无 git 也能正常使用 vault，备份由用户用拷贝等方式自理（推荐 git）。
- 若用户的 git 操作把 conflict markers 带进了 vault.json → 解析失败 → 按落盘铁律一进入只读报错态，绝不自动创建空库覆盖。

## Considered Options

- **自动 push/pull + core 语义合并**（被拒绝）：修改后防抖自动 commit、解锁时自动 pull、分叉时 core 在内存里按 updatedAt 逐字段 LWW 合并。被拒绝的原因：单用户场景冲突本就罕见，自动机制引入的复杂度与"静默合并丢数据"风险不值；用户希望 git 行为完全透明可控。
- **墓碑式删除**（被拒绝）：软删除 + `{id, deletedAt}` 墓碑参与合并，防止已删除记录在合并时复活。被拒绝的原因：同上没有自动合并，且用户接受"删除可能在文本合并时复活、发现后再删一次"作为已知取舍。若日后实际造成困扰，可作为 v2 重新引入。

## Consequences

- 字段级加密 + 确定性序列化仍然保留：它让**不同条目**的跨设备修改可由 git 文本合并自动完成。同一条目两端并发修改则产生 conflict markers → core 停摆 → 用户手工解决。
- 扩展上的合并报告、语义合并审计等设计一并移除；审计日志只记录 secret 读取与配对/令牌事件。
