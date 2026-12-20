# AdaptixServer-rs（方案 A：Rust Core + Go Extender Sidecar）

本目录是 `AdaptixServer` 按 [plan.txt](../plan.txt) 方案 A 进行架构重构的完整工程目录，**不破坏现有 `AdaptixServer/` Go 源码与 `extenders/` `.so` 插件**。

## 架构概览

- **Rust Core (`crates/*`)**：
  - `adaptix-protocol`：REST DTO、`axc2 v1.2.0` 契约结构体、SyncPacket、`MCP 2025-06-18` 协议类型。
  - `adaptix-ipc`：16 字节定长帧头 `AX` 双平面协议（Unix Domain Socket / 回环 TCP）。
  - `adaptix-profile`：`profile.yaml` 解析、`ADAPTIX_*` 环境变量覆写、`rcgen` TLS 自签发、`api_token` 持久化。
  - `adaptix-utils`：SHA256 / 常量时间比较、JWT + OTP、`qqwry.ipdb` 零拷贝二分查询、编码转换。
  - `adaptix-db`：`rusqlite` WAL 存储层，100% 兼容现有 11 张 SQLite 表与索引。
  - `adaptix-axscript`（Phase 4）：基于 `rquickjs`（QuickJS）的原生 Rust AxScript 引擎、`ax.*` API、`bof_pack`、命令解析与路径沙箱。
  - `adaptix-core`：`Teamserver` 状态核心、`MessageBroker`（双优先级/预同步/背压）、`TunnelManager`（SOCKS4/5/Lportfwd/Rportfwd/Terminal）、`EventManager`、`DynamicRouteRegistry`。
  - `adaptix-connector`：`axum 0.7` + `rustls` HTTPS 网关、`/connect` & `/channel` WebSocket、全量 REST API、无状态 MCP（29 工具）、静态 WebUI + 503 诊断占位页、404 诱饵页与动态 HTTP-over-UDS 反代。
  - `adaptix-server`：兼容 `-debug/-profile/-web` 的 CLI 入口、`SidecarSupervisor`（拉起/2s 心跳/崩溃自愈与 Listener 重放）、诊断健康接口（`127.0.0.1:38213/debug/health`）。
- **Go Extender Sidecar (`go-extender-host/`)**：极简 Go 宿主进程，复用 `github.com/Adaptix-Framework/axc2 v1.2.0` 与 Go `plugin.Open`，加载全部 24 个现有 `.so` 插件，并在本地直处理代码页转码、Win32 错误查表、`*io.PipeReader`/`*io.PipeWriter` 隧道/终端桥接与编译进程组隔离。

## 构建与运行

```bash
# 运行 Rust 与 Go 单元测试
make test-rust
make test-go

# 一键构建 dist/adaptixserver + dist/adaptix-extender-host
make dist

# 或在仓库根目录整合构建（含 extenders + Web + Extension-Kit）
cd .. && make server-ext-rs

# 启动（与原版 CLI 兼容，自动拉起并守护 adaptix-extender-host）
./dist/adaptixserver -profile profile.yaml [-web] [-debug] [--sidecar ./adaptix-extender-host]
```
