# examples/spawn — 各语言 spawn `viper-cli get` 示例

[docs/external-integration.md](../../docs/external-integration.md)「各语言 spawn 示例」一节的可运行版本。每个脚本做同一件事：spawn `viper-cli get <条目引用>`（设 `VIPER_CLIENT_NAME`），把取到的密钥**逐字节**写到自己的 stdout（可重定向、可管道），exit code 原样透传。

手动验证（需要运行中的 core、已配对、目标记录 ✅/🔔）：

```sh
node get.mjs <bookmark-id>/<record-name>
python3 get.py <bookmark-id>/<record-name>
go run get.go <bookmark-id>/<record-name>
rustc -O get.rs -o /tmp/viper-get && /tmp/viper-get <bookmark-id>/<record-name>
c++ -o /tmp/viper-get-cpp get.cpp && /tmp/viper-get-cpp <bookmark-id>/<record-name>
```

不进 CI：五个工具链的构建依赖对一个个人项目得不偿失；契约本身由 `crates/viper-cli/tests/e2e.rs` 锁定。
