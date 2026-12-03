# viper

viper 是个人密码与私密信息管理系统的单一领域上下文：严格单用户、个人多设备自用，`viper-core` 是唯一信任锚点。

## Language

### 数据

**Vault（保管库）**:
viper 的加密数据存储。锁定 = 密文字段不可读；明文元数据（标题/URL/标签/备注）保持可搜索。

**Bookmark（书签条目）**:
vault 中的一条私密信息聚合单位，含账号、记录、URL、标签。title 全局唯一但可变；id 不可变，是一切内部引用的锚。

**Record（记录）**:
bookmark 内的单条数据。三种模板：`note`（明文）、`secret`（加密）、`ssh-key`（私钥加密 + 公钥明文）。

**条目引用**:
一条 secret/ssh-key 记录对外暴露的标识，格式 `<bookmark-id>/<record-name>`。重命名 bookmark 不影响任何既有授权。
_Avoid_: 条目路径（初稿用语，基于可变 title，已废弃）

**明文导出**:
扩展提供的全量导出功能，产物为刻意不加密的明文 JSON。它是恢复合同的前提，也是刻意解除数据与 viper 强关联的设计。

**使用（lastUsedAt）**:
书签条目最近一次"被用"的时间。取密、自动填充、在浏览器中打开条目、把条目加入标签组、在 wui 保存条目修改都算使用；被拒绝的取用不算。使用信号与修改时间相互独立：只刷新 lastUsedAt 的使用操作不得改动 updatedAt。

**自动归档**:
可为 vault 配置一个"闲置天数"阈值（0 = 关闭）：闲置超过阈值的活跃条目会被 core 定期转为归档。阈值存在 vault 的设置里、随 vault 同步；归档动作与归档数量留痕于审计日志。

### 组件

**core（`viper-core`）**:
常驻守护进程，系统唯一信任锚点：唯一持有密钥、唯一写入 vault、持有配对/令牌/审计/策略。

**client（`viper-cli`）**:
命令行客户端，本地软件取密的入口。能力为 get-only：只能按条目引用取已暴露的记录，不能 list/遍历。

**shim**:
`viper-cli native-shim` 子命令，扩展与 core 之间的愚蠢管道（stdio ↔ unix socket 帧转发），不持有密钥、不做决策。持有专属客户端身份，是唯一被授权 full 能力的客户端。

**扩展**:
浏览器侧 UI（Chrome MV3），viper 的管理后台：管理页、自动填充、保存拦截、tab 管理、解锁/落锁、git 操作按钮、明文导出。

**消费模式**:
本地软件从 viper 取密的三种形态，按安全优先排序：① 密码命令（`viper-cli get` 写 stdout）② fd/进程替换注入 ③ `viper-cli run` env 注入。用法与代价见 docs/external-integration.md。

**稳定接口**:
`viper-cli` 对外承诺不破坏的命令行契约：`get` 的 stdout 逐字节输出、exit code 语义（0/1/2/127）、`VIPER_CLIENT_NAME` 显示名、锁定排队与 `--wait` 语义。外部应用（含进程内 spawn 集成）只依赖稳定接口；wire 协议是内部实现，不对外承诺。见 docs/adr/0004。

### 安全

**配对（pairing）**:
客户端首次连接的登记握手，须用户带外亲手批准（`viper-cli pairing approve`）。客户端身份 = 公钥指纹 + 用户命名 + 能力等级。

**能力矩阵**:
配对时绑定的客户端能力等级：`full`（全量读写 + 管理操作，仅 shim）、`get-exposed`（按条目引用取已暴露记录，cli 客户端）、`session-unlock`（仅 status + unlock，PAM 直通通道，绑定 pam.identity 派生指纹）。管理边界，不是安全边界。

**令牌（token）**:
一次授权通过后签发的访问凭证，绑定「客户端身份 + 条目引用 + TTL」，vault 锁定即清空。

**三态开关（socketExposure）**:
一条 secret/ssh-key 记录对外的暴露策略：⛔禁止（默认）/ 🔔每次询问 / ✅允许指定客户端。

**解锁模式**:
vault 解锁/落锁的驱动方式。`manual` = 扩展手工输入主密码（默认，首次建库的唯一方式）；`login` = 跟随桌面会话（仅当主密码与桌面登录密码一致时可切换，经 `viper-cli unlock-mode` 双重校验）。

**待恢复态（recovery-pending）**:
login 模式下 PAM 直通解锁失败（登录密码已变更、派生不出密钥）时 core 进入的明确锁定态。纯内存态（core 重启回落普通 locked）；行为与 locked 相同（元数据可读、取密排队），但响亮可辨（扩展横幅 + cli 明确错误）。仅 PAM 路径触发，扩展手动输错不进该态；手动输入当前主密码即恢复，明文导出的恢复合同是最后手段。

**手动同步**:
vault 的 git 同步全部为用户显式动作（本地提交/拉取/推送按钮）。viper 不处理任何 git 逻辑，冲突由用户自行负责。
