# viper 设计文档

> 版本：v0.2（设计定稿，第五轮质询修订）
> 状态：v1 已实现并交付（docs/specs/v1.md 全部 user story）；v1.1（§7.2/§7.3 login 解锁模式）与 ssh-agent（§9）未动工。
> 本文档是设计质询（grilling）的最终共识，作为后续所有开发会话的统一口径。
> 术语以 [GLOSSARY.md](./GLOSSARY.md) 为唯一权威；关键取舍见 [docs/adr/](./docs/adr/)。
>
> v0.2 相对 v0.1 的主要修订：条目路径改为 id-based 条目引用；删除自动 git 同步与语义合并（全手动，ADR-0002）；解锁模式显式化（manual 默认 / login 可切换）；客户端能力矩阵（ADR-0003）；恢复合同取代"无改密码流程"（ADR-0001）；v1/v1.1 范围切分。

---

## 1. 系统概述

viper 是个人密码与私密信息管理系统，类似 1Password，严格单用户、个人多设备自用。核心理念：**viper-core 是系统中唯一存放和接触私密信息的地方**，所有本地桌面软件通过 viper-cli 获取私密信息，浏览器通过扩展获取。扩展同时是 viper 的管理后台。

系统由三个组件构成：

| 组件 | 技术 | 职责 |
|---|---|---|
| `viper-core` | Rust 常驻 daemon | 信任锚点：唯一持有密钥、唯一写入 vault、持有配对/令牌/审计/策略 |
| `viper-cli` | Rust | 命令行客户端（get-only）；本地软件获取私密信息的入口；兼作 native messaging shim |
| `viper` 扩展 | TypeScript / Chrome MV3 | 管理后台：管理页、自动填充、保存拦截、tab 管理、解锁/落锁、git 按钮、明文导出（自 vipper 演进） |

平台支持：Linux 与 macOS 桌面。鸿蒙端为远期规划（见 §12）。

---

## 2. 术语表

以 [GLOSSARY.md](./GLOSSARY.md) 为唯一权威。开发中最易混淆的三条：

- **条目引用**：socket 寻址格式 `<bookmark-id>/<record-name>`。用不可变的 bookmark id，**不用可变 title**——重命名 bookmark 不影响任何既有令牌、白名单与外部配置。书签管理界面的条目预览提供该引用的复制按钮。
- **能力矩阵**：shim = `full`（唯一管理后台通道）；cli 客户端 = `get-exposed`。这是管理边界（ADR-0003）。
- **解锁模式**：`manual`（默认，扩展手工输入主密码）/ `login`（跟随桌面会话，仅当主密码 = 登录密码时可切换）。

---

## 3. 架构与通道

```
                        ┌─────────────────────────────┐
                        │         viper-core          │
                        │  (Rust daemon, 信任锚点)     │
                        │                             │
                        │  · 密钥（仅内存，mlock）      │
                        │  · vault.json 唯一写入者     │
                        │  · 配对/令牌/审计/策略       │
                        │  · ssh-agent 协议端点        │
                        └──────▲─────────────▲────────┘
                     UDS 0600  │             │  UDS 0600
                     +peercred │             │  +peercred
               ┌───────────────┴──┐   ┌──────┴───────────────┐
               │    viper-cli     │   │  shim (native-shim)  │
               │  (get-only;      │   │  愚蠢管道,           │
               │   git/msmtp/dsh…)│   │  专属身份=full       │
               └──────────────────┘   └──────▲───────────────┘
                                             │ stdio
                                       Native Messaging
                                       (allowed_origins 钉死)
                                             │
                                  ┌──────────┴───────────┐
                                  │    viper 扩展 (MV3)   │
                                  │  管理后台/填充/tab     │
                                  └──────────────────────┘
```

- **cli → core**：Unix domain socket。文件权限 0600；连接首帧 `$peer.hello` 自报 pid，core 经 `/proc` 读回做 UID 校验（peercred）。无 TCP 端口，无浏览器恶意网页可达面。
- **扩展 → core**：Chrome Native Messaging 拉起 shim（`viper-cli native-shim`），stdio 帧与 UDS 帧同构，原样转发。`allowed_origins` 钉死固定扩展 ID（沿用 vipper M40 的固定 manifest key 方案）。
- **wire 加密**：沿用 vipper 已验证的协议设计——客户端持有长期 X25519 身份密钥对（私钥文件 0600），每次连接 ephemeral X25519 交换 → HKDF-SHA256（salt = 双方会话公钥排序拼接的 SHA-256，info = 协议常量）→ AES-GCM 256 会话密钥。密文小包自描述 `{v, iv, data}`，AAD 绑定 `{id, session}` 防重放乱序。
- **配对与能力矩阵**：新客户端首次连接登记指纹，状态"待批准"，须用户**带外**亲手批准：`viper-cli pairing approve <fingerprint>`。`clients.json` 绑定「指纹 → 能力等级」：shim 专属身份 = `full`；其余 cli 客户端 = `get-exposed`。吊销 = 删除指纹。该矩阵是管理边界，不是安全边界（ADR-0003，见 §13）。
- **首跑序列**：部署脚本安装二进制 + native messaging manifest → core 启动（无 vault，待建库态）→ 首次打开扩展，Chrome 拉起 shim → shim 触发配对登记 → 用户执行 `viper-cli pairing approve`（部署脚本提示）→ shim 获得 `full` → 扩展弹出"创建主密码" → core 初始化 vault。
- **core 生命周期**：Linux 由 `systemd --user` 拉起，macOS 由 launchd LaunchAgent 拉起。
- **本地软件接入**：三种消费模式按安全优先排序——密码命令（`get` stdout）/ fd 进程替换注入 / `viper-cli run` env 注入——见 [docs/external-integration.md](./docs/external-integration.md)。

---

## 4. 数据模型

vault 顶层结构（序列化为单个 `vault.json`）：

```jsonc
{
  "header": {
    "version": 1,
    "kdf": { "algo": "argon2id", "m": 65536, "t": 3, "p": 4, "salt": "<b64>" }
  },
  "bookmarks": [ /* 按 id 排序 */ ],
  "tags": [],
  "linkedInfos": [],
  "settings": {}
}
```

**Bookmark**（自 vipper 沿用）：

```jsonc
{
  "id": "uuid",
  "title": "全局唯一（active+archived）",
  "remarks": "",
  "tags": ["tag-id"],
  "linkedInfos": ["linkedinfo-id"],
  "urls": [{ "url": "…", "match": "host|exact|prefix" }],
  "accounts": [{ "username": "…", "password": {"$enc": …} }],
  "records": [ /* VaultRecord，见下 */ ],
  "status": "active|archived",
  "createdAt": 0, "updatedAt": 0, "lastUsedAt": 0
}
```

**VaultRecord** 三种模板：

- `note`：`{ template:"note", name, content }` — 明文
- `secret`：`{ template:"secret", name, content: {"$enc":…}, socketExposure? }`
- `ssh-key`：`{ template:"ssh-key", name, privateKey: {"$enc":…}, publicKey, comment, socketExposure? }` — 私钥加密存储，ssh-agent 协议层只暴露签名能力，私钥永不出 core

**唯一性约束**（沿用 vipper M39）：title 全局唯一；同条目内记录 name 唯一。写路径统一强制；自动路径（导入/拦截保存）用序号后缀去重不阻断流程。

**删除即物理删除**：不使用墓碑。多设备 git 合并时已删除记录可能被对端旧副本复活，属已确认取舍（ADR-0002），用户发现后再删一次即可。

**tab 快照不进 vault**：tab group 快照留在扩展本地 `chrome.storage.local`，现状不动，不同步。

---

## 5. 加密设计

- **密钥派生（单层，无 KEK/DEK，ADR-0001）**：`Argon2id(主密码, salt) → 32 字节密钥`。参数 m=64MiB, t=3, p=4（RFC 9106 推荐档），salt 随机 16 字节存文件头。派生只在解锁时发生一次。
- **字段加密**：仅 `accounts[].password`、`records[].content`（secret）、`records[].privateKey`（ssh-key）加密。算法 **XChaCha20-Poly1305**（192-bit 随机 nonce，无重用风险）。
- **密文自描述**：`{"$enc":"v2","nonce":"<b64>","data":"<b64>"}`，版本字段保留未来算法/结构迁移空间（含未来引入 KEK/DEK 的可能）。
- **密文稳定**：未修改的字段不重新加密，envelope 原样写回（git diff 语义的前提）。
- **元数据明文**：title/URL/remarks/tags 刻意明文——diff 可读、锁定态可搜索。这是已确认的取舍（见 §13 威胁模型）。
- **改主密码 = 恢复合同**（ADR-0001）：viper 不提供"修改密码"功能。改密码流程 = 扩展切到 `manual` 模式 → 清除 local 数据 → 创建新主密码 → 导入之前的**明文导出**（导入时密文用新密钥重新加密）→ 如需再把配置切回 `login` 模式。**前提：改登录密码之前必须持有明文导出**（`login` 模式下主密码 = 登录密码）。
- **内存卫生**：密钥与解密后的敏感值用 `zeroize` 清零，`mlock` 防 swap；锁定/退出即清零。

---

## 6. 存储与落盘协议

### 6.1 文件布局

单文件 `vault.json`：pretty-printed JSON（2 空格缩进），结构体键序固定，bookmarks 按 id 排序，文件末尾单换行。**确定性序列化是 git diff 质量的前提。**

### 6.2 写路径

```
变更请求 → 内存模型变更 + 唯一性校验
        → 立即确定性序列化
        → 写同目录 .vault.json.<pid>.tmp
        → fsync(临时文件)
        → rename 原子覆盖 vault.json
        → fsync(目录)
```

- **write-through 立即落盘**（数据安全）；落盘之后没有任何自动 git 动作。
- rename 前把上一份好版本保留为 `vault.json.bak`。
- `flock` 锁文件保证单写入者（防双 core 实例）。
- core 内存模型是运行时真源；文件是持久化快照。

### 6.3 三条铁律（防数据丢失，不可绕过）

1. **解析失败 = 停摆，不是重来。** 启动时 vault 解析失败（含用户 git 操作把 conflict markers 带进文件的情况），core 进入只读报错状态，**绝不自动创建空 vault 覆盖坏文件**。恢复路径：`.bak` → git 历史，人工执行。
2. **写失败不丢内存。** 落盘失败（磁盘满等），core 继续以内存数据服务，报错并重试，不崩溃。
3. **先校验，后替换。** 任何导入/恢复，整体校验（结构 + 唯一性）通过前一个字节不写。

### 6.4 工程保障

- property test：序列化 → 解析往返恒等。
- 解析器 fuzz。
- 崩溃注入测试：在写盘各步骤之间 kill -9，重启后必须恢复到旧版或新版之一。
- `header.version` 显式版本，未来格式演进走显式迁移。

### 6.5 手动 git 同步（ADR-0002）

**viper 不处理任何 git 逻辑。** 不同步、不合并不自动提交；git 层面的问题（分叉、冲突、push 被拒）由用户自行负责。扩展只提供三个便捷按钮，它们是 git 命令的直接封装：

| 按钮 | 行为 | 置灰条件 |
|---|---|---|
| 本地提交 | 把当前工作树提交为一个 commit（用户输入 message） | 未 `git init` |
| 拉取 | `git pull` | 未配置远程 |
| 推送 | `git push` | 未配置远程 |

- **仓库初始化**：扩展提供「初始化本地仓库」按钮（core 执行 `git init -b main`）。
- **远程配置**：扩展设置页填写远程地址（core 执行 `git remote add origin <url>`）。推荐远程：NAS 自托管 Gitea（SSH 推拉）。
- **单 main 分支**：写入入口只有扩展、core 是唯一写入者，不使用 worktree/多分支。
- **git 可选**：无 git 也能正常使用 vault；备份可由用户用拷贝等方式自理，推荐 git。
- **冲突后果**：不同条目的跨设备修改因字段级加密 + 确定性序列化可由 git 文本合并自动完成；同条目并发修改产生 conflict markers → 下次解析失败 → 铁律一停摆，用户手工解决。
- **删除复活**：多设备合并时已删除记录可能复活（无墓碑），已确认取舍（ADR-0002）。

---

## 7. 解锁与锁定模型

**核心语义：解锁模式是 core 配置文件中的显式配置项。** `manual`（默认）= 扩展手工输入主密码；`login` = 跟随桌面会话（登录解锁、锁屏落锁）。**仅当主密码与桌面登录密码一致时，才允许切换到 `login` 模式**（配合 ADR-0001 的恢复合同）。切换由 `viper-cli unlock-mode login` 执行双重校验：core 派生所输密码的密钥与内存中当前密钥比对（vault 须已解锁），本地再走 login PAM 栈验证登录密码，两者皆过才写配置；core 启动只读配置不重复校验。切到 `login` 后扩展手动解锁保留为兜底（主密码 == 登录密码，手动输入同一密码依然可解锁）。

### 7.1 manual 模式（v1 默认）

- **解锁**：扩展弹出主密码输入。**首跑建库**：vault.json 不存在时，打开扩展即弹出"创建主密码"，core 据以初始化 vault。
- **落锁**：扩展锁定按钮；另以 `chrome.idle` API 检测系统 `locked` 状态通知 core 落锁（Chromium 内置、跨平台的 v1 过渡方案，v1.1 由系统级信号替换）。
- **macOS/Linux 行为一致**，无平台差异。

### 7.2 login 模式 — Linux（v1.1）

- **解锁 = 登录时 PAM 直通**。自研 `pam_viper.so`（Rust，`pam-bindings`），参照 `pam_gnome_keyring` 模式挂入 sddm 栈：
  - `/etc/pam.d/sddm`：auth 阶段捕获登录密码，模块内跨 auth→session 持有 authtok（无过渡文件），session 阶段 setuid 到目标用户后发送给 viper-core 完成解锁。
  - `/etc/pam.d/viper-lock`（专用栈，ADR-0005）：锁屏解屏（quickshell 锁屏的 `PamContext.config` 指向它）同样经 PAM auth 重新解锁。quickshell 的 PAM helper **只调 `pam_authenticate`**（无 setcred/session），栈内模块无法得知整体认证结果，因此用 jump 语法保证 `pam_viper` 仅在认证成功后执行：
    ```
    auth  [success=1 default=ignore]  pam_unix.so
    auth  requisite                   pam_deny.so
    auth  optional                   pam_viper.so  direct
    ```
- **落锁 = 锁屏时**。core 订阅 logind 会话对象的 `Session.Lock` D-Bus 信号（`loginctl lock-session` 无条件发出；hypridle 的 `lock_cmd` 正是靠它拉起锁屏），收到即清零密钥。login 模式下激活；manual 模式仍由 `chrome.idle` 过渡方案覆盖。**不用 `LockedHint` 属性**：它依赖会话方调 `SetLockedHint`，GNOME/mutter 会调，但 Hyprland 栈没有任何组件调（v1.1 真机发现，属性恒为 false）。
- **部署契约**：锁屏触发链必须带 `loginctl lock-session`（现实中由 hypridle 的 `on-timeout`/`before_sleep_cmd` 接线，`lock_cmd` 拉起锁屏；部署脚本校验此配置，core 启动时观测不到 logind 会话则响亮警告）。落锁信号缺失时 fail-open（不落锁），属已知降级。
- **PAM 通道身份**：`pam_viper.so` 与 core 的 socket 通道使用专用身份私钥（`pam.identity`，见 §11.3），core 从其派生指纹（类 shim.identity 机制），配对时绑定 `session-unlock` 能力（§8）。锁屏路径以用户身份运行直接可读；sddm 路径以 root 运行，读后 setuid。
- **派生失败 = 待恢复态**：PAM 捕获的密码派生不出正确密钥（登录密码已变更）时，core 进入明确的"待恢复"锁定态（纯内存态，core 重启回落普通 locked），响亮报错（扩展横幅 + cli 明确错误），绝不重试轰炸、绝不误初始化新库。仅 PAM 路径触发；扩展手动输错维持普通错误。恢复走 ADR-0001 的恢复合同或手动输入正确密码。
- **跨 DM/WM 兼容性**：PAM 是所有显示管理器的通用层；`Session.Lock` 信号是 logind 提供的 WM 无关观测点（`LockedHint` 属性在 Hyprland 栈上无人设置，不可用）。

### 7.3 login 模式 — macOS（v1.1）

- **解锁**：主密码持久化于登录钥匙串（login keychain），ACL 限定仅 viper-core 可读。core 在会话启动时取回并解锁。密码可与登录密码不同。Touch ID 加固留 v2。
- **落锁/解屏检测**：监听 `NSDistributedNotificationCenter` 的 `com.apple.screenIsLocked` / `com.apple.screenIsUnlocked`。解屏后从钥匙串重新取回密码解锁。

### 7.4 锁定态行为

- 锁定 = 密文字段不可解密（密钥已清零）。
- **明文元数据保持可读**：搜索、列表在锁定态可用；tab 管理（groups 视图）与书签视图同门控——未解锁先弹解锁界面，dismiss 后可只读浏览本地快照（2025-11 修订：原设计为锁定态完全无门控）。
- 锁定态到达的取密请求**挂起排队**（不报错），解锁后按各记录 socketExposure 策略放行（✅ 自动签发令牌；🔔 弹询问）。`viper-cli get --wait N` 阻塞等待，超时返回明确错误。

---

## 8. 安全策略与审计

- **能力矩阵（ADR-0003）**：`clients.json` 绑定「客户端指纹 → 能力等级」。shim 专属身份 = `full`（全量读写 + 管理操作）；cli 客户端 = `get-exposed`（仅能 `get` 按条目引用取 socketExposure 允许的记录，无 list/遍历）；v1.1 追加 `session-unlock`（仅 `status` + `unlock`，PAM 直通专用，绑定 `pam.identity` 派生指纹，见 §7.2）。
- **三态开关（socketExposure）**：每 secret/ssh-key 记录独立策略，⛔（默认）/ 🔔 / ✅（按客户端指纹白名单）。书签管理界面的条目预览提供条目引用复制按钮，便于在外部程序/配置中使用。
- **令牌**：授权通过后签发，绑定「客户端指纹 + 条目引用 + TTL」（默认 8h），vault 锁定即清空。
- **审计日志**：每次 secret 读取记录（客户端指纹、条目引用、时间、结果），append-only 滚动截断（默认 1000 条）。
- **安全状态本地化**：审计日志（`audit.log`）、已配对客户端（`clients.json`）、令牌状态均存 core 数据目录的独立本地文件，**不进 vault.json、不跨设备同步**——它们是每台机器各自的安全记录。

---

## 9. SSH agent

- 完整实现 SSH Agent 协议（Internet Draft），使用 `ssh-agent-lib` crate，暴露 `SSH_AUTH_SOCK`（UDS），ssh/git 等工具无感知直接使用。
- 私钥作为 `template:"ssh-key"` 记录存 vault（加密、socketExposure、审计全继承）。
- agent 端点只实现身份列表与签名等协议操作，**私钥永不出 core 进程**。
- 不支持的操作（如加载外部私钥进 agent）明确拒绝。
- 实施顺序视自用优先级插入（见 §11.1 范围切分）。

---

## 10. 迁移（vipper → viper）

- 独立工具 **`vipper2viper`**（同一 Cargo workspace 的独立 bin，共享 `viper-vault` crate），不污染 `viper-cli` 子命令。
- 输入：vipper 的全明文导出文件（`VaultExport v2` JSON）。
- 语义：整体校验（结构 + 唯一性）通过后原子写入（铁律三）；敏感字段用 Argon2id 派生密钥重新加密；幂等可重跑。
- 切换标准：连续两周所有新增/修改只发生在 viper；旧扩展只读；之后导出旧数据存档、停用。

---

## 11. 工程布局与部署

### 11.1 范围切分

- **v1**：`viper-vault` + `viper-core`（落盘/审计/能力矩阵/manual 解锁模式）+ `viper-cli`（get / native-shim / pairing approve）+ `vipper2viper` + chrome 扩展（管理页/填充/手动解锁/条目引用复制按钮/git 按钮/明文导出）。
- **v1.1**：PAM 直通 + logind/macOS 锁屏监听 + macOS 钥匙串解锁（即 `login` 解锁模式）。Linux 批先行（§7.2），macOS 钥匙串（§7.3）随后；`login` 模式替换 `chrome.idle` 过渡落锁，`manual` 模式保留之。
- **ssh-agent**：视自用优先级插入。

### 11.2 仓库结构（monorepo `viper`）

```
viper/
├── crates/
│   ├── viper-core/      # daemon
│   ├── viper-cli/       # cli + native-shim 子命令
│   ├── viper-vault/     # 数据模型 + 加密 + 落盘协议（共用库）
│   ├── vipper2viper/    # 迁移工具
│   └── pam-viper/       # pam_viper.so（v1.1，Linux login 直通；厚库薄壳）
├── extension/           # 现有 vipper 扩展迁入（TS/WXT/MV3）
└── docs/
```

协议消息在 Rust 侧用 serde 类型定义（`viper-vault`），TS 侧手工镜像（消息量小，不上 codegen）。

### 11.3 XDG 布局（Linux；macOS 沿用同一路径逻辑）

| 内容 | 路径 |
|---|---|
| 可执行文件 | `~/.local/bin/`（viper-core、viper-cli、vipper2viper） |
| 数据 | `$XDG_DATA_HOME/viper/`（默认 `~/.local/share/viper/`）：vault.json、.bak、audit.log、clients.json、git 仓库、pam.identity（v1.1，PAM 通道身份私钥，0600） |
| 配置 | `$XDG_CONFIG_HOME/viper/`（默认 `~/.config/viper/`）：含 `unlock.mode`（`manual`\|`login`） |
| 运行时 | `$XDG_RUNTIME_DIR/viper/`：socket、pid/lock（0700；macOS 无 XDG_RUNTIME_DIR，回退 `~/.local/run/viper/`） |
| PAM 模块（v1.1） | `/usr/lib/security/pam_viper.so`（需 root 安装，部署脚本处理） |
| systemd | `~/.config/systemd/user/viper-core.service` |

### 11.4 部署脚本

单一部署脚本完成：编译/复制二进制到 `~/.local/bin`、写入 systemd user unit（或 launchd plist）、注册 native messaging manifest、**提示用户执行首次 `viper-cli pairing approve`**；v1.1 追加（半自动，root 步骤用户亲手执行）：安装 `pam_viper.so` 到 `/usr/lib/security/`（幂等）、生成 `/etc/pam.d/sddm` 与专用 `/etc/pam.d/viper-lock` 的片段与插入指引、校验 hypridle 的 `loginctl lock-session` 接线、生成 `pam.identity` 并提示配对批准。首次运行时引导用户做一次明文导出（ADR-0001 恢复合同的起点）。

### 11.5 Rust 关键依赖

`argon2`、`chacha20poly1305`（RustCrypto）、`zeroize` + `secrecy`、`serde`/`serde_json`、`tokio`（或 threads + mio，实现期定）、`ssh-agent-lib`；v1.1 追加 `pam-bindings`（Linux）、`keyring`（macOS）、`zbus`（logind D-Bus，Linux）。

---

## 12. 鸿蒙端（远期）

- **触发条件**：桌面端连续自用一个月无数据事故后，启动预研。
- **形态**：只做**只读查看器**（输入主密码 → Argon2id/XChaCha20 解密 → 搜索/展示/复制），不写回。
- **同步通道**：届时在 git-over-HTTPS 与华为 Cloud Kit 之间重新评估；现在不绑定任何方案。

---

## 13. 威胁模型（已确认的边界）

**防：**
- 磁盘/远程仓库被读：敏感字段 XChaCha20-Poly1305 + Argon2id 抗爆破。
- 锁屏/离开时的内存密钥：`login` 模式下锁屏即清零（§7）；`manual` 模式下由手工锁定 + `chrome.idle` 过渡检测覆盖。
- 未配对客户端、跨用户访问：UDS 0600 + peercred + 配对确认。
- 通道窃听/重放：X25519+HKDF+AES-GCM + AAD 绑定。

**不防（明确接受）：**
- 已登录会话内的同 UID 恶意进程（可 ptrace core 读内存密钥，或自起 shim 冒充管理后台）。**客户端能力分层（ADR-0003）是管理边界，不提升对此类攻击者的防御水位**——分层的目的是防误用与审计归因。
- 元数据（标题/URL/标签）在磁盘与 Gitea 远程明文可见。
- 明文导出文件本身是刻意的明文（ADR-0001）：其保管责任在用户（可自行用其他工具加密备份）。
- `login` 模式下 logind 配置缺失导致不落锁（fail-open，部署脚本校验 + 启动警告缓解）；`manual` 模式下用户不锁定、`chrome.idle` 检测失效时的窗口期。
- 已取走的明文副本不可回收：锁定只闸住未来的取密请求（§7.4 挂起排队），对已进入消费方进程内存的副本（如 dsh 环境变量中的 API key）零约束——`/proc/<pid>/environ` 同 UID 可读，与上一条同一水位。
- git 文本合并导致已删除记录复活（ADR-0002，用户发现后再删一次）。
- 用户 git 操作把 conflict markers 带进 vault.json → core 停摆不自动修（铁律一）。

---

## 14. v2 候选（不在 v1 范围）

- macOS Touch ID 解锁（钥匙串 ACL 生物识别升级）。
- 解锁时整文件 MAC 校验（明文元数据防篡改加固）。
- tab group 快照跨设备同步。
- 鸿蒙只读查看器。
- 家庭/共享场景（如出现需求，走"给对方公钥加密导出文件"的体外方案，不进核心模型）。
- 墓碑式删除（若"删除复活"实际造成困扰，重新引入，见 ADR-0002）。
- KEK/DEK 双层（若恢复合同被证明过于脆弱；`$enc` 版本字段已留迁移空间，见 ADR-0001）。
- 能力矩阵加固：core 校验对端进程 `/proc/<pid>/<exe>`（ADR-0003 方案 C）。
