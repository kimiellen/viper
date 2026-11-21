# 13: 部署脚本（集成收口）

**What to build:** 用户在一台新机器上跑一次部署脚本即完成全部安装：编译并复制二进制（viper-core、viper-cli、vipper2viper）到 `~/.local/bin`；写入并启用 systemd user unit（Linux）或 launchd plist（macOS）；注册 native messaging manifest；明确提示用户执行首次 `viper-cli pairing approve`（批准 shim）；引导用户完成首次明文导出（ADR-0001 恢复合同的起点）。XDG 布局遵守 DESIGN.md §11.3（macOS 无 XDG_RUNTIME_DIR 时回退 `~/.local/run/viper/`）。演示方式：干净虚拟机/容器中跑脚本 → core 自启 → 扩展首跑创建密码 → 取密闭环可用。

**Blocked by:** 07, 08, 09, 10, 11, 12

**Status:** ready-for-agent

- [ ] 单脚本完成编译 + 二进制安装到 `~/.local/bin`
- [ ] systemd user unit（Linux）/ launchd plist（macOS）写入并启用
- [ ] native messaging manifest 注册到 Chrome 目录
- [ ] 明确提示首次 `viper-cli pairing approve`
- [ ] 引导首次明文导出（恢复合同起点）
- [ ] XDG 布局（含 macOS 回退路径）
- [ ] 干净环境端到端验收：脚本 → 自启 → 建库 → 取密闭环
