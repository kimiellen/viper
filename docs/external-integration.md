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

## 进程内集成：viper-cli 作为稳定接口

有插件/源码能力的应用（模式 1 的内化形态）在进程内 spawn `viper-cli get`：加密通道、配对、锁定排队全部由 cli 二进制完成，消费方只看到"进程进、字节出"。**这条路线与语言无关**——TS/Python/Go/Rust/C++ 的集成代码形状完全一致（见下节示例）。

viper 承诺以下接口**稳定**（破坏其中任何一条 = breaking change，见 [ADR-0004](adr/0004-spawn-cli-stable-interface.md)）：

1. **stdout 契约**：`get` 成功时 stdout = 密钥原文**逐字节**——不追加尾换行（PEM 私钥本身以换行结尾，追加会让两者无法区分）；多行密钥完整保真。消费方应**读全部字节**，不要按行读。
2. **exit code 语义**：`0` 成功；`1` 取密/运行失败（未配对、⛔ 拒绝、--wait 超时、core 不可达等）；`2` 用法错误（参数形状，任何网络 I/O 之前）；`run` 的目标命令不存在 = `127`；`run` 子进程退出状态原样透传。
3. **`VIPER_CLIENT_NAME`**：spawn 时设置此环境变量（如 `dsh`），该次连接在**配对列表**（`clients.json`）中以该名显示。审计日志记录的是客户端**指纹**——先在配对列表里按名查到指纹，再据此对照审计条目。不设置时默认 `viper-cli`。
4. **锁定排队与 `--wait`**：vault 锁定或 🔔 待决时取密请求挂起排队，解锁/批准后自动继续；`--wait N` 给单次取密加 N 秒超时（超时 = exit 1），省略 = 无限等。

明确**不**承诺（内部实现，随时可变，请勿依赖）：

- UDS socket 路径之外的 wire 协议：帧格式、握手时序、加密参数（外部应用**不允许**直连 socket，能力矩阵外无此通道）；
- stderr 文案（人类可读，不供机器解析；判断结果用 exit code）。

注意 shell 场景的对应关系：`$(viper-cli get …)` 命令替换会剥掉**全部**尾换行（适合单行密码，不适合多行密钥）；多行密钥请用模式 2 的 `<(...)`（fd 字节流完整）或本节示例的 spawn 读法。

## 各语言 spawn 示例

统一演示同一场景：spawn `viper-cli get <条目引用>`、设 `VIPER_CLIENT_NAME`、读全部 stdout 字节、按 exit code 分支。每段可直接抄；可运行版本见 [examples/spawn/](../examples/spawn/)。

**TypeScript / Node**（≥18，ESM）：

```ts
import { spawnSync } from 'node:child_process';

const r = spawnSync('viper-cli', ['get', REF], {
  env: { ...process.env, VIPER_CLIENT_NAME: 'my-app' },
  encoding: 'buffer',
});
if (r.status === 2) throw new Error(`usage error (caller bug): ${r.stderr}`);
if (r.status !== 0) throw new Error(`viper-cli get failed (${r.status}): ${r.stderr}`); // 1 = 取密失败/超时
const secret: Buffer = r.stdout; // 密钥原文逐字节（多行保真，无尾换行）
```

**Python**（≥3.9）：

```python
import os, subprocess

r = subprocess.run(["viper-cli", "get", REF],
                   env={**os.environ, "VIPER_CLIENT_NAME": "my-app"},
                   capture_output=True)
if r.returncode == 2:
    raise RuntimeError(f"usage error (caller bug): {r.stderr.decode()}")
if r.returncode != 0:  # 1 = 取密失败/超时
    raise RuntimeError(f"viper-cli get failed ({r.returncode}): {r.stderr.decode()}")
secret: bytes = r.stdout  # 密钥原文逐字节（多行保真，无尾换行）
```

**Go**：

```go
cmd := exec.Command("viper-cli", "get", ref)
cmd.Env = append(os.Environ(), "VIPER_CLIENT_NAME=my-app")
var stdout, stderr bytes.Buffer
cmd.Stdout, cmd.Stderr = &stdout, &stderr
if err := cmd.Run(); err != nil {
    code := 1
    var exitErr *exec.ExitError
    if errors.As(err, &exitErr) { code = exitErr.ExitCode() }
    if code == 2 { return fmt.Errorf("usage error (caller bug): %s", stderr.String()) }
    return fmt.Errorf("viper-cli get (%d): %s", code, stderr.String()) // 1 = 取密失败/超时
}
secret := stdout.Bytes() // 密钥原文逐字节（多行保真，无尾换行）
```

**Rust**：

```rust
let out = std::process::Command::new("viper-cli")
    .args(["get", REF])
    .env("VIPER_CLIENT_NAME", "my-app")
    .output()?;
if !out.status.success() {
    let code = out.status.code().unwrap_or(1);
    let why = String::from_utf8_lossy(&out.stderr);
    if code == 2 { return Err(format!("usage error (caller bug): {why}").into()); }
    return Err(format!("viper-cli get ({code}): {why}").into()); // 1 = 取密失败/超时
}
let secret: Vec<u8> = out.stdout; // 密钥原文逐字节（多行保真，无尾换行）
```

**C++**（POSIX：fork + exec + pipe，不经 shell）：

```cpp
struct Fetch { int code; std::string out; };  // code: 0 成功 / 1 取密失败 / 2 用法错误 / 127 不存在
static Fetch fetch_secret(const char* ref) {  // <unistd.h> <sys/wait.h> <string> <stdexcept>
    int fds[2];
    if (pipe(fds) != 0) throw std::runtime_error("pipe");
    pid_t pid = fork();
    if (pid == 0) {                         // 子进程：stdout → pipe（stderr 继承父进程）
        dup2(fds[1], STDOUT_FILENO);
        close(fds[0]); close(fds[1]);
        setenv("VIPER_CLIENT_NAME", "my-app", 1);
        execlp("viper-cli", "viper-cli", "get", ref, (char*)nullptr);
        _exit(127);
    }
    close(fds[1]);
    std::string secret; char buf[4096]; ssize_t n;
    while ((n = read(fds[0], buf, sizeof buf)) > 0) secret.append(buf, n);
    close(fds[0]);
    int status = 0; waitpid(pid, &status, 0);
    return { WIFEXITED(status) ? WEXITSTATUS(status) : 1, secret };
}
// 用法：Fetch r = fetch_secret(ref); r.code == 2 = 调用方 bug；!= 0 = 取密失败；
// r.out = 密钥原文逐字节（多行保真，无尾换行）
```

## dsh 集成注意

- **CredentialProvider 插件（模式 1 内化）**：插件内 spawn `viper-cli get <ref>` 并设 `VIPER_CLIENT_NAME=dsh`，密钥只进 dsh 进程内存——这是长期方案，对接契约见上节「进程内集成」。
- **refs 优先级高于环境变量**：`~/.dsh/.credentials.yaml` 的 `refs.<NAME>` 是存储值，先于启动环境生效。`viper-cli run -e <NAME>=… -- dsh` 只有在 refs 中没有同名条目时才生效；必须先 unset（或删掉该行）再启动。
- **登录自启动**：vipper 时代需要包一层"反复 get 直到成功"的轮询循环；viper 的锁定排队语义已将其取代——直接 `viper-cli run --wait 300 -e … -- <cmd>`，等待期间只产生一条排队请求，解锁后自动继续。
