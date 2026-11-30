# 锁屏解屏重解锁走专用 viper-lock PAM 栈，不挂共享 login 栈

**Status**: accepted

锁屏解屏（quickshell 锁屏的 `PamContext`）需要像 sddm 登录一样把密码直通给 viper-core（DESIGN.md §7.2）。但现实约束：**quickshell 的 PAM helper 只调 `pam_authenticate`**——不调 `pam_setcred`，不开 session（见 quickshell `src/services/pam/subprocess.cpp`）。PAM 栈内模块因此**无法得知整体认证结果**：直接往 `auth` 阶段挂密码捕获模块，每次输错密码都会把错误密码推给 core，误触发 待恢复态。DESIGN §7.2 原稿的 hyprlock 方案（auth 阶段直发）在此不成立。

## Considered Options

- **方案 A：把 `pam_viper` 追加进共享 `/etc/pam.d/login` 栈**（未选）：`login` 栈是多层 include（`system-local-login` → `system-auth`），jump 注入点脆弱；且副作用扩大——所有 TTY 登录都会触发 vault 解锁，超出"跟随桌面会话"的语义；改动共享栈还影响其他 PAM 消费者。
- **方案 B：不碰 PAM，改锁屏 QML 在 `onLoginSucceeded` 用 `Quickshell.Io.Process` 把密码写进 `viper-cli unlock` 的 stdin**（未选）：无过渡文件可行，但 QML 改动面更大、要给 cli 身份放开 `unlock` 能力，且放弃了"PAM 是所有显示管理器通用层"的 §7.2 原则——换个锁屏实现就要重写一遍。
- **方案 C（选定）：新建专用 PAM 服务 `/etc/pam.d/viper-lock`，用 jump 语法保证 `pam_viper` 仅在认证成功后执行；锁屏 QML 的 `PamContext.config` 指向它（一行改动）**：

  ```
  auth  [success=1 default=ignore]  pam_unix.so
  auth  requisite                   pam_deny.so
  auth  optional                   pam_viper.so  direct
  ```

  `success=1` 跳过紧随的 `requisite pam_deny`（失败路径在此终止栈）；`pam_viper` 只在密码验证通过后到达，`direct` 参数让它在 `sm_authenticate` 里直接投递。quickshell 的 helper 以用户身份运行，连 socket 天然满足 peercred 同 UID；sddm 侧（root）维持原有 auth 捕获 + session 投递 + setuid 方案，两条栈共享同一份 `pam.identity`（`session-unlock` 能力）。

## Consequences

- 锁屏解屏密码只在认证**成功**后到达 core——输错锁屏密码不会误触发 待恢复态；该态保持"登录密码已变更"的单一语义。
- `/etc/pam.d/viper-lock` 是部署脚本生成的静态片段，有版本；锁屏 QML 需一行 `config: "viper-lock"` 改动（qylock 主题更新覆盖时须补回——记入部署体检指引）。
- 该栈极简（无 faillock 等附加模块），只用于锁屏解屏；登录链路仍走 `/etc/pam.d/sddm`。
- **改判的触发条件**：锁屏实现更换为自带完整 PAM 生命周期的组件（如 hyprlock）时，可直接挂其自带栈，viper-lock 栈退役。
