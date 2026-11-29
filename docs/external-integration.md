# 外部应用接入：三种消费模式

本地软件（dsh、git、msmtp、restic……）从 viper 取密的三种形态，**按安全优先排序，越靠前越安全**：能用前面的模式就不要用后面的。

> 编号说明：本文档自 viper 起收敛为三种模式。vipper 旧文档（socket-access.md §9）中的"模式 1 应用直连 socket API"不再单列——viper-cli 是本地软件取密的唯一入口（DESIGN.md §3），能力矩阵为 `get-exposed`（ADR-0003）；有插件/源码能力的应用内化模式 1 的 `viper-cli get` 调用即可。因此 viper 的"模式 3" = vipper 旧编号的"模式 4"。

## 共同前提

无论哪种模式，以下机制一致生效：

- **配对**：每个 cli 客户端首次连接须用户带外批准（`viper-cli pairing approve <fingerprint>`），见 DESIGN.md §3。
- **能力矩阵**：cli 客户端一律 `get-exposed`——只能按条目引用取已暴露的记录，不能 list/遍历。
- **三态开关**：目标记录的 socketExposure 须为 ✅（白名单含该客户端）或 🔔（每次扩展弹窗询问）；⛔（默认）不可达。
- **锁定排队**：vault 锁定时取密请求挂起排队，解锁后自动继续；`--wait N` 给每次取密加 N 秒超时（省略 = 无限等）。
- **审计**：每次取密留痕（客户端指纹、条目引用、时间、结果）。

## 模式 1：密码命令模式（★★★★ 安全 / 首选）

目标软件支持"执行命令获取密钥"类配置时优先用。密钥从 cli stdout 直接进应用堆内存：不进 environ、不遗传子进程、用完可清零。

```sh
# git
git config credential.helper '!f() { echo password="$(viper-cli get <bookmark-id>/<record-name>)"; }; f'
# msmtp
passwordeval "viper-cli get <bookmark-id>/<record-name>"
# restic / offlineimap / mutt 等同理：--password-command、对应配置项
```

有插件/源码能力的应用（如 dsh 的 `CredentialProvider` 抽象）可在进程内直接调用 `viper-cli get`，密钥只活在应用内存——这是本模式的内化形态。

## 模式 2：fd / 进程替换注入（★★★ / 通用）

目标软件支持"从文件读 key"时用 shell 进程替换，生成 memfd 不落盘：

```sh
app --key-file <(viper-cli get <bookmark-id>/<record-name>)
```

## 模式 3：`viper-cli run` env 注入（★★ / 兜底但最通用）

```sh
viper-cli run [--wait N] -e VAR=<bookmark-id>/<record-name> [-e ...] -- <cmd> [args...]
```

语义（2026-11-30 设计定稿）：

- `-e`/`--env` 可重复、至少一个；VAR 名须为合法环境变量名（`[A-Za-z_][A-Za-z0-9_]*`）且不重复，违反 = usage 错误（exit 2）。
- **串行取密，任一失败即整体中止**（exit 1，错误指明是哪个 VAR），绝不带着半套环境变量启动子进程。
- `--wait N` 作用于**每一次**取密（与 `get --wait N` 同一机制）；省略 = 无限等。
- 取密完成后 viper-cli **exec 替换自身进程映像**启动目标命令：父进程地址空间销毁（明文副本随之消失），Ctrl-C 等信号由终端直达目标进程，退出码/128+signal 原样透传；命令不存在 exit 127。
- 子进程继承父进程的全部环境变量与 stdio。

**必须知道的代价**（仅用于不支持前两种模式的软件）：

- env 位于 `/proc/<pid>/environ` 公开接口，**同 UID 进程一条 `cat` 可读**；
- 环境变量**自动遗传给所有子进程**；
- 明文伴随进程终身，viper 锁定只闸住未来的取密，已注入的副本不可回收（DESIGN.md §13 已确认的边界）。

## dsh 集成注意

- **refs 优先级高于环境变量**：`~/.dsh/.credentials.yaml` 的 `refs.<NAME>` 是存储值，先于启动环境生效。`viper-cli run -e <NAME>=… -- dsh` 只有在 refs 中没有同名条目时才生效；必须先 unset（或删掉该行）再启动。能接受插件时仍以模式 1（CredentialProvider 插件）为长期方案。
- **登录自启动**：vipper 时代需要包一层"反复 get 直到成功"的轮询循环；viper 的锁定排队语义已将其取代——直接 `viper-cli run --wait 300 -e … -- <cmd>`，等待期间只产生一条排队请求，解锁后自动继续。
