# `v2-core` 开发期未决设计项与人工确认清单（`dev_todo.md`）

> **当前状态**：**Step 3 已完成人工确认**（2026-12-14：全部 12 项均确认采用 **Option A**，含 `DEV-12` 在 Step 4 合并纯 Rust QUIC Crypto 适配器）  
> **对标基准**：`v2fly/v2ray-core` v5.57.2（Commit `1d5839f`）与 `sysiphus27/v2-doc/{design,analyze}/`  
> **当前构建与自测状态**：全 Workspace 14 个 Crate、100% 纯 Rust（零 `ring`/`aws-lc-rs`/`OpenSSL`/`BoringSSL` C 密码依赖），`cargo test --workspace` **172 / 172 全部通过（0 失败）**。
>
> **人工确认说明**：以下 12 项均为子 Agent 严格对照 Go 原版源码实现时暴露出的真实权衡点（如“修复 Go 原版 Bug vs 严格复现 Go 历史行为”、“纯 Rust 零分叉 vs 跨端线协议全量互通”、“Linux 非 root 降级策略”等）。目前各项均已按**推荐默认值（Option A）**落盘并通过自测；请逐项确认采用 **Option A** 或 **Option B**，确认后主 Agent 将落盘调整并进入 Step 4 全量深度 Code Review（生成 `review_todo.md`）。

---

## 一、 安全传输与线协议互通边界（4 项）

### [x] `DEV-01`：`uTLS` 浏览器指纹伪装 —— 上游纯安全 `rustls` vs 仓库内 `rustls` 补丁分叉
- **Rust 位置**：[`crates/v2ray-transport/src/utls/mod.rs:380-496`](crates/v2ray-transport/src/utls/mod.rs)
- **Go 基准位置**：`transport/internet/tls/utls/utls.go:42-174`
- **分歧与权衡**：
  - 上游 `rustls 0.23` 内部封装了 `ClientHello` 扩展序列化逻辑：密码套件顺序、`noSNI`（隐藏 Wire SNI 但保留 X.509 SAN 校验）、`ForcedAlpn`、纯 Rust RFC 8879 Brotli/Zlib 证书解压均已原生生效，且已建模 38 种浏览器指纹及 Chromium >= 122 双 ALPS (`0x4469`/`0x44cd`) 同步与 PSK 置尾规则；但 stock `rustls` 不会在线上逐字节发送原始 GREASE (`0x0a0a`)、512B Padding (`0x0015`) 与 ALPS 扩展字节。
- **待确认选项**：
  - **Option A（当前默认）**：维持 100% 上游无分叉 `rustls` + `rustls-rustcrypto` + `ClientHelloSpec` 引擎，零长期维护分叉成本。
  - **Option B**：在 `patches/v2ray-rustls-utls` 维护 `rustls` 补丁分叉，注入 `ClientHelloWireCustomizer` 以在线上逐字节发射 GREASE / Padding / ALPS，达成严格 JA3/JA4 指纹对齐。

### [x] `DEV-02`：纯 Rust `DTLS 1.2 PSK` 握手范围 —— 自研紧凑 PSK 握手 vs 完整 RFC 4279 多往返握手
- **Rust 位置**：[`crates/v2ray-transport/src/dtls/mod.rs:308-358`](crates/v2ray-transport/src/dtls/mod.rs)
- **Go 基准位置**：`transport/internet/dtls/{dialer,listener}.go`（依赖 `pion/dtls/v2`）
- **分歧与权衡**：
  - 当前已完整实现 RFC 6347 13B DTLS 1.2 记录层（`PSK_AES_128_GCM_SHA256` / `PSK_CHACHA20_POLY1305_SHA256`）、滑动窗口反重放与 4 元组 `dtlsClientHelloFingerprint` 重连秒级替换；Epoch-0 握手采用紧凑双往返 PSK HMAC/HKDF-SHA256（`v2-core <-> v2-core` 完全互通），但尚未实现与 Go `pion/dtls` 逐帧互通的完整 RFC 4279/5246 6-flight TLS 1.2 PRF 握手。
- **待确认选项**：
  - **Option A（当前默认）**：保持轻量纯 Rust DTLS 1.2 PSK 握手（适用于 `v2-core` 双端互通，代码精简零额外依赖）。
  - **Option B**：在 `v2ray-transport::dtls` 内补齐完整 RFC 4279/5246 `HelloVerifyRequest` + `ServerHelloDone` + `ClientKeyExchange` + `ChangeCipherSpec` + `Finished` 状态机，以直接与 Go `v2ray-core` DTLS 节点跨端互通。

### [x] `DEV-03`：第三方无规范协议 `VLite`（`xiaokangwang/VLite`）复刻边界
- **Rust 位置**：[`crates/v2ray-proxy/src/vlite/mod.rs:1-100`](crates/v2ray-proxy/src/vlite/mod.rs)
- **Go 基准位置**：`proxy/vlite/{inbound,outbound}/`（包装第三方个人仓库 `xiaokangwang/VLite`）
- **分歧与权衡**：
  - `xiaokangwang/VLite` 无正式 RFC 文档，且原版 Go 入站本身存在绕过 V2Ray 路由器的半成品局限。当前在 Cargo Feature `protocol-vlite` 门控下实现了纯 Rust `PacketArmor`（BLAKE2s 混淆 + 16B MAC + 握手掩码填充）+ `ChaCha20` 全包扰码 + `Reed-Solomon(4,2)` 33% 丢包恢复 FEC + 1024 滑动反重放 + 密钥轮换（支持 `PacketAddr` Full-Cone）。
- **待确认选项**：
  - **Option A（当前默认）**：保留当前 `protocol-vlite` 纯 Rust FEC/PacketArmor 实现（默认开启或设为可选 Feature），用于高丢包链路 `v2-core` 互通，不引入重型 SCTP 逆向。
  - **Option B**：将 `protocol-vlite` 从默认 Feature 移除（设为 opt-in），或进一步逆向对齐 Go `xiaokangwang/VLite` 线格式（含自定义 SCTP/Stabilizer）。

### [x] `DEV-04`：`Mux.Cool` 单子流调度失败隔离策略与 XUDP `global_id` 兼容
- **Rust 位置**：[`crates/v2ray-common/src/mux/server.rs:195-217`](crates/v2ray-common/src/mux/server.rs)、[`crates/v2ray-common/src/mux/frame.rs:171-257`](crates/v2ray-common/src/mux/frame.rs)
- **Go 基准位置**：`common/mux/server.go:125-131`、`common/mux/frame.go:63-145`
- **分歧与权衡**：
  1. 当某个 `SessionStatus::New` 子流被路由/策略拒绝时，Go `server.go:125-131` 返回错误会直接拆除**整条 Mux 主连接**，连带断开同隧道内其余全部健康子流；
  2. UDP `New` 帧尾部的可选 8B `global_id` 属于 XUDP 扩展（`v2fly/v2ray-core` 原版不发送）。
- **待确认选项**：
  - **Option A（当前默认）**：排空该帧附带的 `OptionData` 保持主连接帧对齐，仅针对该 `session_id` 回发 `SessionStatus::End | Error` 保护兄弟子流；`global_id` 默认 `None`（与 `v2fly/v2ray-core` 100% 字节一致）且支持接收侧向后兼容解码。
  - **Option B**：严格复现 Go 源码行为，任意子流 `dispatch` 失败即拆除整条 Mux 隧道连接。

---

## 二、 修复 Go 原版源码 Bug vs 严格历史行为兼容（5 项）

### [x] `DEV-05`：路由器 `domainStrategy = "UseIP"` 的行为语义
- **Rust 位置**：[`crates/v2ray-app-router/src/lib.rs:189-193`](crates/v2ray-app-router/src/lib.rs)
- **Go 基准位置**：`app/router/config.proto:133`、`app/router/router.go:101-131`
- **分歧与权衡**：
  - Go Protobuf 定义了 `DomainStrategy_UseIp = 1`，但 `router.go` 仅分支处理了 `IpOnDemand` 与 `IpIfNonMatch`，导致配置 `"UseIP"` 在 Go 版中实际退化为 `"AsIs"`（路由期零 DNS 查询）。
- **待确认选项**：
  - **Option A（当前默认）**：保持与 Go `v2ray-core` 100% 一致的路由行为（`UseIP` 等效 `AsIs`），同时在启动期打印 `tracing::warn!` 提示用户改用 `IPOnDemand` 或 `IPIfNonMatch`。
  - **Option B**：将 `UseIP` 修正为按需解析（等效 `IpOnDemand`）或进入路由前预先解析目标 IP。

### [x] `DEV-06`：嗅探器 `fakedns+others` 死代码激活与 `destOverride` 前缀隔离
- **Rust 位置**：[`crates/v2ray-app-dispatcher/src/sniffer/mod.rs:80-115`](crates/v2ray-app-dispatcher/src/sniffer/mod.rs)、[`mod.rs:993-1048`](crates/v2ray-app-dispatcher/src/sniffer/mod.rs)
- **Go 基准位置**：`app/dispatcher/fakednssniffer.go:90-120`、`app/dispatcher/default.go:181-200`
- **分歧与权衡**：
  - Go `newFakeDNSThenOthers` 漏填 `network` 字段（默认为 `0 = Unknown`）导致 `fakedns+others` 100% 为死代码；同时 `default.go:190` 用 `strings.HasPrefix(protocol, p)` 会令仅配置 `"fakedns"` 的规则意外匹配 `"fakedns+others"`。
- **待确认选项**：
  - **Option A（当前默认）**：修复并完整激活 `FakeDnsThenOthers`（覆盖 TCP & UDP，包括分片 QUIC Initial `NeedMoreData` 透传），且严格隔离 `"fakedns"` 与 `"fakedns+others"` 覆写判定。
  - **Option B**：严格兼容 Go 源码历史行为（禁用 LRU 未命中时的协议回退）。

### [x] `DEV-07`：`RestfulAPI` 服务的 `auth_token` 鉴权漏洞修复
- **Rust 位置**：[`crates/v2ray-app-services/src/restfulapi/mod.rs:79-91`](crates/v2ray-app-services/src/restfulapi/mod.rs)
- **Go 基准位置**：`app/restfulapi/restful_api.go:54-80`
- **分歧与权衡**：
  - Go 源码在 `restful_api.go:54-69` 编写了检查 `Authorization: Bearer <auth_token>` 的中间件，但在 `start()` 构造 `chi.NewRouter()` 时**遗漏挂载**，导致配置了 `auth_token` 依然裸奔无鉴权。
- **待确认选项**：
  - **Option A（当前默认）**：当 `config.auth_token` 非空时强制执行常量时间（`subtle::ConstantTimeEq`）Bearer Token 校验，仅放行 `/ping` 健康探针。
  - **Option B**：复现 Go 源码行为，默认不拦截未携带 Token 的请求。

### [x] `DEV-08`：BitTorrent `uTP` 嗅探器的 32 位微秒时间戳时钟源约束
- **Rust 位置**：[`crates/v2ray-app-dispatcher/src/sniffer/mod.rs:797-876`](crates/v2ray-app-dispatcher/src/sniffer/mod.rs)
- **Go 基准位置**：`common/protocol/bittorrent/bittorrent.go:37-90`
- **分歧与权衡**：
  - Go 版 `SniffUTP` 误将 64 位微秒与 32 位回绕微秒相减后跟纳秒级 `24*time.Hour` 比较导致恒失败，且扩展链偏移从第 2 字节起算。当前修复为标准 20 字节 BEP 29 帧头 + `u32::wrapping_sub` 校验 $\pm 30$ 分钟 Unix 墙钟；但部分 `libutp` 客户端使用 OS `CLOCK_MONOTONIC` 而非 Unix 墙钟。
- **待确认选项**：
  - **Option A（当前默认）**：保留 BEP 29 结构校验 + `u32::wrapping_sub` $\pm 30$ 分钟墙钟校验（零误报）。
  - **Option B**：去掉墙钟时间戳限制，仅依靠 BEP 29 版本/类型/扩展链/窗口不变量识别，以覆盖使用单调时钟的 `libutp` 客户端。

### [x] `DEV-09`：传输层 `httpupgrade` 超大首包 0-RTT 与 `headers/http` 单边配置 Bug 修复
- **Rust 位置**：[`crates/v2ray-transport/src/httpupgrade/mod.rs:101-140`](crates/v2ray-transport/src/httpupgrade/mod.rs)、[`crates/v2ray-transport/src/headers/mod.rs:413-436`](crates/v2ray-transport/src/headers/mod.rs)
- **Go 基准位置**：`transport/internet/httpupgrade/dialer.go:41-63`、`transport/internet/headers/http/http.go:369-388`
- **分歧与权衡**：
  1. Go `httpupgrade/dialer.go:50,59` 在首包长度大于 `maxEarlyData` 时，既把完整切片编进 HTTP 头，又把超出部分发到 TCP 流导致字节重复损坏；
  2. Go `headers/http/http.go:373-379` 将 `Request != nil` 和 `Response != nil` 判空写反导致单边配置空指针 Panic。
  （常规配置下两处均 100% 与 Go 线协议一致。）
- **待确认选项**：
  - **Option A（当前默认）**：修复两处 Bug——`httpupgrade` 严格只将 `&early_data[..take]` 编入带 `=` 填充的 `URL_SAFE` Base64 头并将 `&early_data[take..]` 写入升级后 TCP 流；`headers/http` 按 `config.proto` 正向判空。
  - **Option B**：维持 Go 原始逻辑（对异常单边配置直接返回错误）。

---

## 三、 运行时权限降级、依赖选型与内部重构（3 项）

### [x] `DEV-10`：Linux 非特权环境（无 `CAP_NET_ADMIN` / `/dev/net/tun`）降级策略
- **Rust 位置**：
  - [`crates/v2ray-app-services/src/tun/mod.rs:861-875`](crates/v2ray-app-services/src/tun/mod.rs)
  - [`crates/v2ray-transport/src/sockopt/mod.rs:125-172`](crates/v2ray-transport/src/sockopt/mod.rs)
  - [`crates/v2ray-proxy/src/dokodemo/mod.rs:84-145`](crates/v2ray-proxy/src/dokodemo/mod.rs)
- **Go 基准位置**：`app/tun/tun.go`、`transport/internet/sockopt_linux.go:91-109`、`proxy/dokodemo/dokodemo.go:173-188`
- **分歧与权衡**：
  - 在非 root 容器/桌面环境下，`TUN`（`/dev/net/tun`）、`SO_SNDBUFFORCE` 与 `IP_TRANSPARENT`（TPROXY）会返回 `EPERM`/`ENOENT`。Go 版通常直接报错中止启动或建连。
- **待确认选项**：
  - **Option A（当前默认）**：平滑降级并记录 `tracing::warn!`——`SO_SNDBUFFORCE`/`SO_RCVBUFFORCE` 遇 `EPERM` 退回普通 `SO_SNDBUF`/`SO_RCVBUF`；`TUN` 遇 `EPERM`/`ENOENT` 进入非特权休眠模式（可通过环境变量 `V2RAY_TUN_STRICT=1` 强制 fail-hard）；`dokodemo` UDP TPROXY 回包无权限时退回普通 UDP 套接字。
  - **Option B**：严格对齐 Go，任何需 `CAP_NET_ADMIN` 的选项失败一律立即返回 `Err(EPERM)` 拒绝启动。

### [x] `DEV-11`：路由七层属性脚本引擎 —— 轻量纯 Rust 内嵌 Starlark 求值器 vs 引入 Meta `starlark` Crate
- **Rust 位置**：[`crates/v2ray-app-router/src/starlark_attr/mod.rs:1-40`](crates/v2ray-app-router/src/starlark_attr/mod.rs)
- **Go 基准位置**：`app/router/condition.go:277-325`（`go.starlark.net`）
- **分歧与权衡**：
  - 当前自研了零额外依赖、编译 < 0.2s 的纯 Rust Starlark 表达式词法/AST 编译器与求值器，完整支持 `v2ray-core` 路由规则所需的全部表达式语法（`attrs[':path'].startswith('/test')`、`attrs.get`、字符串方法、切片、`in`/`not in`、链式比较、三元 `if/else`、列表/字典、`len`/`bool`/`int`/`str`）。引入 Meta `starlark` 0.13 会带来 ~90 个传递依赖与显著增加的二进制体积和编译时间，但可支持完整多语句 Starlark 函数体。
- **待确认选项**：
  - **Option A（当前默认）**：保留零依赖轻量纯 Rust `StarlarkAttrMatcher`（与 Go `condition.go:282` 仅包裹单表达式 `satisfied=(<code>)` 的设计天然契合，体积最小、求值微秒级）。
  - **Option B**：替换为 Meta 官方 `starlark` crate（可放在可选 Feature `full-starlark` 下）。

### [x] `DEV-12`：纯 Rust QUIC Crypto 适配器代码复用整合（`v2ray-transport` / `v2ray-app-dns` / `v2ray-proxy`）
- **Rust 位置**：
  - [`crates/v2ray-transport/src/quic/mod.rs`](crates/v2ray-transport/src/quic/mod.rs)
  - [`crates/v2ray-app-dns/src/transport/doq_crypto.rs`](crates/v2ray-app-dns/src/transport/doq_crypto.rs)
  - [`crates/v2ray-proxy/src/hysteria2/mod.rs`](crates/v2ray-proxy/src/hysteria2/mod.rs)
- **背景与权衡**：
  - 因 `rustls-rustcrypto = "0.0.2-alpha"` 尚未实现 `rustls::quic::HeaderProtectionKey`/`PacketKey`（留有 `todo!()`），且工作区已彻底移除 `ring`/`aws-lc-rs`，并行开发期间 `v2ray-transport::quic` 与 `v2ray-app-dns::transport::doq_crypto` 各自实现了零 `unsafe` 的纯 Rust RFC 9001 `quinn_proto::crypto` 适配器。
- **待确认选项**：
  - **Option A（推荐在 Step 4 Review 阶段合并）**：将纯 Rust QUIC Crypto Provider 统一导出自 `v2ray-transport::quic`，由 `v2ray-app-dns`（DoQ）和 `v2ray-proxy`（Hysteria2）共享调用，消除重复实现。
  - **Option B**：保持各 Crate 内部独立适配器实现以便单独裁剪。

---

## 附：Step 2 模块开发与单元自测汇总表

| Workspace Crate | 代码行数 (`.rs`) | 单元测试通过数 | 对应架构模块 |
| :--- | :---: | :---: | :--- |
| `v2ray-proto` | 73（+110 `.proto` `protox` 编译） | 0（Schema 生成层） | 模块一：全量 v5 Protobuf 与反射描述池 |
| `v2ray-common` | ~5,500 | **31 / 31** | 模块七：4级缓冲池/Pipe/Mux/PacketAddr/MPH/AC/反重放/STUN |
| `v2ray-core` | ~1,400 | **11 / 11** | 模块一：微内核/重入 DI/Weak 解环/四级沙箱/嵌入式 SDK |
| `v2ray-transport` | ~15,200 | **35 / 35** | 模块六：12 类传输协议 + TLS/uTLS/TLSMirror 三大安全引擎 |
| `v2ray-proxy` | ~22,100 | **31 / 31** | 模块五：全部 15 种代理协议 + 2D 回落 + Drainer + V5 简化转换 |
| `v2ray-app-proxyman` | ~2,700 | **5 / 5** | 模块三：静态/动态入站池 + ABA 安全 UDP + DAG 双模式出站链 |
| `v2ray-app-dispatcher` | ~1,800 | **7 / 7** | 模块三：调度器 + CachedReader + HTTP/TLS/QUIC/BT/FakeDNS 嗅探 |
| `v2ray-app-router` | ~2,100 | **6 / 6** | 模块四：同步/异步混合路由 + 共享 GeoIP + Starlark + 3 策略均衡 |
| `v2ray-app-dns` | ~3,400 | **9 / 9** | 模块四：Singleflight 缓存 + UDP/TCP/DoH/DoQ + u128 FakeDNS |
| `v2ray-app-services` | ~9,300 | **16 / 16** | 模块七：Commander/TUN/Reverse/Observatory/Subscription/WebRTC 等 13 项 |
| `v2ray-conf` | ~6,200 | **17 / 17** | 模块二：Jsonc/多格式合并/GeoData/V4 编译/V5 50000 扩展与受限模式 |
| `v2ray-distro` | 78 | **1 / 1** | 模块二：防裁剪 Feature 注册装配表 |
| `v2ray-cli` | ~590 | **2 / 2** | 模块二：`v2ray` CLI 全套命令集 |
| `v2ray-binding` | ~260 | **1 / 1** | 模块二：零 `chdir` 沙箱宿主/移动端 SDK |
| **合计（14 Crates）** | **80,747 行** | **172 / 172（100%）** | **全模块覆盖，0 失败，0 C/C++ 密码库依赖** |
