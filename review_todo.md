# `v2-core` 全量 Code Review 问题与待确认清单（`review_todo.md`）

> **审查与闭环阶段**：Step 4（全量 14 Crate 审计）$\rightarrow$ Step 5（人工确认）$\rightarrow$ **Step 6 + 4 项深度 Go 互通扩展全量闭环（零遗留待实现项；284/284 单元测试 + 74/74 Linux 真机客户端-服务端及 Rust↔Go v5.57.2 双向联调 100% 通过）**  
> **前置确认基准**：已完整落实 [`dev_todo.md`](./dev_todo.md) 全部 12 项决策，并将 `DEV-01`（uTLS 线级定制）、`DEV-02`（DTLS 1.2 PSK 6-Flight + RRPIT 13 项 Go 对齐）、`DEV-03`（VLite 官方 7 层线协议）全部升级至 **Option B 完整 Go 线级互通**，同时补齐 TLSMirror `mirrorenrollment` 与 `v2ray engineering tlsmirror-enrollment-link` CLI。  
> **纯 Rust 零 C 依赖校验**：`cargo tree --edges normal | rg '(\bring\b|aws-lc|openssl|boring)'` 输出为空（**100% Pure Rust Verified**，0 compiler warnings，0 manifest warnings）。

### 审查总览与最终闭环状态

| 审查维度 | 结论汇总 |
| :--- | :--- |
| **核心密码学与线格式基线（已逐比特核验并实机跨端互通）** | VMess AEAD、VLESS、Trojan、Shadowsocks、SS2022、SOCKS4/4a/5、WireGuard `Noise_IKpsk2`、Hysteria2（HTTP/3 `/auth` + UDP 分片）、**VLite 官方 7 层协议（`ConstantXor`/`PolyXor` + `AES-256-SIV-CMAC` + `UdpUni`/`PacketArmor` + DTLS 1.2 CCM-8 + 动态 RS FEC + `FilteredConn`/`sctp-proto` + Layer 7 UDP 全锥控制）**、WS/HTTPUpgrade 0-RTT、gRPC `gun`、mKCP、QUIC、TLS Merkle 钉扎、**uTLS 线级 `ClientHello`（GREASE/512B Padding/ALPS/SCT/ECH GREASE/HRR CH2/Firefox 双 KeyShare）**、**DTLS 1.2 PSK（`pion/dtls/v3` 6-Flight 全三套件 `0xC037`/`0x00A8`/`0xCCAB`）**、**RRPIT（`packetToStream` + `smux` v1/v2 + RaptorQ `Al=1` + 通道洪泛）**、**TLSMirror + `mirrorenrollment`（HKDF-Expand-Only + h2c 主确认 + RoundTripper 正/反向 Bootstrap + CLI）** —— **全部完成真机 Rust ↔ Go v5.57.2 互通验证**。 |
| **Review 修复与扩展闭环统计** | **5/5 确认项已闭环**；**36/36 P0 + 18/18 P1 + 8/8 P2 已修复**；**全部 4 项深度扩展（DTLS+RRPIT、TLSMirror `mirrorenrollment`、uTLS 线级定制、VLite 7 层协议）及 V5 JSON `IPOrDomain` 字符串反序列化对齐全部落地清零**。 |

---

## 一、 人工确认的架构与修复范围决策项（5/5 已执行闭环）

### [x] `REV-CONFIRM-01`：本轮 Step 6 联调前的修复批次范围 —— **已确认并执行 Option A**
- **执行结果**：全量修复全部 36 项 P0 + 18 项 P1 + 8 项 P2（含 `DEV-12` 合并纯 Rust QUIC Crypto 适配器、删除 `proxyman/mux.rs` / `packet_addr.rs` 与 `v2ray-proxy/common.rs` 重复实现）。

### [x] `REV-CONFIRM-02`：高阶特性（`tlsmirror` / `rrpit` / `dtls` / `webrtc` / `utls` / `vlite`）深度实现 —— **全部遗留项已清零**
- **执行结果**：
  - `v2ray-transport::dtls` & `rrpit`：完整实现 `pion/dtls/v3` 6-Flight DTLS 1.2 PSK（`0xC037`/`0x00A8`/`0xCCAB`）与 RRPIT 全部 13 项 Go 线级对齐，真机 Rust↔Go 双向互通全绿；
  - `v2ray-transport::tlsmirror` & `v2ray-cli`：完整实现 `mirrorenrollment`（HKDF-Expand-Only 派生、Enrollment Link 编解码、`ServerEnrollmentProcessor` + RAII 守卫、h2c 主确认 + `PrimaryIngressOutbound`、RoundTripper 正/反向 Bootstrap、环路保护、载体握手接入及 `v2ray engineering tlsmirror-enrollment-link` CLI），真机 Rust↔Go 双向互通与 CLI 互解码全绿；
  - `patches/rustls` & `v2ray-transport::utls`：补齐线级 `ClientHello` 定制（GREASE/512B Padding/ALPS/SCT/ECH GREASE/HRR CH2/Firefox 双 KeyShare/PSK 置尾），抓包校验与 Go TLS 服务端联调全绿；
  - `v2ray-proxy::vlite`：完整复刻官方 `xiaokangwang/VLite` 7 层线协议，4 种配置组合 Rust↔Go 双向联调全绿；
  - `v2ray-app-services::webrtc`：100% 纯 Rust `str0m` + `dimpl` 实现真实 ICE + SDP + DTLS + SCTP `"v2ray-webrtc"` DataChannel。

### [x] `REV-CONFIRM-03`：`v2ray-cli` 参数、子命令与退出码 Go v5 兼容 —— **已确认并执行 Option A**
- **执行结果**：补齐多 `-d` 目录加载、`.v5.json`/`.v5.jsonc` 自动识别、`V2RAY_LOCATION_CONFIG` 目录解析、`<exe_dir>`/XDG 资产兜底、点分环境变量、`tls certChainHash` 别名、`tls ping` 实测握手、`api bi/bo/addi/addo/rmi/rmo` 全量 gRPC 子命令及规范退出码（`run` 配置错退出码 `23`，其余子命令错误退出码 `1`）。

### [x] `REV-CONFIRM-04`：`subscription` 远端 HTTPS 抓取与定时刷新 —— **已确认并执行 Option A**
- **执行结果**：基于纯 Rust `hyper` + `tokio-rustls` 实现 `https://`、chunked 编码、301/302 重定向、60s 周期刷新循环（受 `CancellationToken` 管理）、受限模式 WireGuard/传输字段补齐与 `restrict_tag_name` 校验。

### [x] `REV-CONFIRM-05`：`log` 模块全局 `tracing_subscriber::Layer` 落盘与 `FollowLog` 打通 —— **已确认并执行 Option A**
- **执行结果**：实现热切换 Sink 的 `V2RayTracingLayer`，全工程 `tracing` 事件真实落盘并广播至 gRPC `FollowLog`，缺失 `cfg.error` 时默认 `Console + Warning`。

---

## 二、 P0 级必修复缺陷清单（36/36 已修复）

### A. 跨 Crate 配置契约、安全沙箱与格式探测（6/6）

- [x] **`REV-P0-01`｜V4 Shadowsocks-2022 入站 `type_url` 错配** — V4 入站改为打包 `ServerConfig` 并补 `key` 别名与入站兼容。
- [x] **`REV-P0-02`｜Hysteria2 传输层被双重包裹 TLS** — 在 `TransportPlugin` 新增 `handles_own_security()` 并由 `Hysteria2Transport` 返回 `true`。
- [x] **`REV-P0-03`｜Restricted Mode 沙箱逃逸与任意宿主机文件读取** — 关闭全部 3 处逃逸路径（V4 拒绝受限模式、`geodata` 禁止回退 `std::fs`、`wireguard` 透传 `RestrictedMode`）。
- [x] **`REV-P0-04`｜`"auto"` 配置格式探测误按 V4 编译 V5 JSON** — V4 DTO 严格校验并拦截 V5 专属结构；`auto` 不再对 JSON 文本误回退二进制 Protobuf；CLI 识别 `.v5.json`/`.v5.jsonc`。
- [x] **`REV-P0-05`｜V5 `streamSettings.transport` 的 `#FullMessageName` 保留前导 `#`** — 使用 `strip_type_url` 剥离 `#` 并查表。
- [x] **`REV-P0-06`｜V5 `commander` 缺失官方短名 `"subscriptionmanager"` 与 `"instmanservice"`** — 已在 `convert_simplified_commander` 补齐。

### B. 数据面编排、管道与路由/GeoData（9/9）

- [x] **`REV-P0-07`｜非 PacketAddr UDP 出站拨号误建 TCP 套接字** — `internet::dial_stream` 在 `dest.network == Network::Udp` 时正确路由至 `"udp"` 传输插件。
- [x] **`REV-P0-08`｜Unix 域套接字入站未显式设 `"domainsocket"` 时误绑 TCP** — `StreamWorker` 与 `internet::listen_stream` 对 `Network::Unix` 强制选用 `"domainsocket"`。
- [x] **`REV-P0-09`｜`UdpWorker::start` 启动竞态丢弃首批入站 UDP 包** — 引入 `PacketConnReady`（`OnceLock + Notify`）消除回调启动竞态。
- [x] **`REV-P0-10`｜`proxyman/src/mux.rs` 持 `DashMap` 锁跨 `.await` 死锁与重复实现** — 删除 1,006 行重复 `mux.rs`/`packet_addr.rs`，统一委托 `v2ray_common::{mux, packetaddr}`。
- [x] **`REV-P0-11`｜`OutboundDialerCore::dial` 过早覆写 `dest.address` 破坏 SNI 及 Mode B DNS 泄漏** — 保留原始域名供 TLS SNI/WS/H2/QUIC 使用，解析延后至系统套接字拨号并跳过 Mode B 本地解析。
- [x] **`REV-P0-12`｜`CachedReader` 与 `metered_pipe` 不反向传播下游 `interrupt()`** — 在 `PipeInner` 增设 `closed_or_errored()` 通知并在中继协程 `select!` 反向中断上游。
- [x] **`REV-P0-13`｜`PipeInner` 单一 `writer_waker` 被并发 Mux 写者覆盖死锁** — 升级 `SmallVec` 多 Waker 全量唤醒，并在 Mux Client/Server 串行化主干写入。
- [x] **`REV-P0-14`｜V5 `SimplifiedConfig` 路由与 DNS 转换器未加载 `geoip.dat`/`geosite.dat`** — 接入 `AppEnv::fs()` 完整水合 GeoIP/GeoSite（含 `@attr` 与内置 `geoip:private`）。
- [x] **`REV-P0-15`｜全局 GeoIP 缓存键忽略 `file_path`** — 缓存键升级为 `(file_path, code)`。

### C. DNS 死锁、崩溃与单飞投毒（4/4）

- [x] **`REV-P0-16`｜本地/代理域名 DNS 服务器忽略 `skip_dns_resolve` 导致自递归死锁** — `dial_local_tcp` 与 `sockopt::resolve_destination_addrs` 严格尊重 `skip_dns_resolve` 走 OS 解析。
- [x] **`REV-P0-17`｜`doq_crypto.rs` ChaCha20 QUIC 解密 Panic + `quic://` DNS 泄漏（含 `DEV-12`）** — 删除 `doq_crypto.rs` 及 `hysteria2` 重复 QUIC Crypto，统一复用 `v2ray_transport::quic` 加固纯 Rust 适配器并拒绝非 `quic+local://`。
- [x] **`REV-P0-18`｜独立 `FakeDnsPool` 与 `"servers": ["fakedns"]` 脑裂** — 优先复用实例已注册的 `dyn FakeDnsEngine`。
- [x] **`REV-P0-19`｜`CachedTransportResolver` Singleflight 调用方取消导致 `inflight` 永久泄漏** — 改用独立 `tokio::spawn` + Drop Guard 清理 `inflight`。

### D. 代理协议 Go 互通、并发安全与数据完整性（10/10）

- [x] **`REV-P0-20`｜代理协议上行 EOF 提前调用 `c_write.shutdown()` 撕断 WS/mKCP 下行** — 全部协议上行 EOF 仅 `flush()` 并切换 `downlink_only` 定时器。
- [x] **`REV-P0-21`｜`v2ray-proxy/src/common.rs` 重复 `BloomRing` 高误判率** — 删除重复实现，全面复用 `v2ray_common::antireplay` 与 `packetaddr`。
- [x] **`REV-P0-22`｜`InboundUdpRelay` 每包 `tokio::spawn` 乱序与泄漏** — 改为有界顺序 `mpsc` 写回 + 子 `CancellationToken`/`Drop` 清理与失效流驱逐。
- [x] **`REV-P0-23`｜Hysteria2 ALPN 误协商 `"h2"` 与丢弃 HTTP/3 控制流** — 空 ALPN 强制 `["h3"]`、全程持有控制 `SendStream` 并派生 `accept_uni()` 排空循环，同时联调修正 HTTP/3 `/auth` 路径并省略 `SETTINGS_H3_DATAGRAM(0x33)` 以 100% 互通 Go `quic-go/http3`。
- [x] **`REV-P0-24`｜Shadowsocks 首块 AEAD 漏检内层 `io::Result` 及长度边界** — 正确解包错误并拒绝 `raw_len == 0 || raw_len > 0x3FFF`。
- [x] **`REV-P0-25`｜Shadowsocks 2022 四重 P0 缺陷** — 切片首包 `<= 8192B`、验签后写入有界反重放、空响应干净 EOF、按 `(user_psk_id, client_sid)` 维护独立 UDP 会话表。
- [x] **`REV-P0-26`｜VLite 真实 UDP 帧不匹配** — 对齐裸 UDP 包读写并消除重复 `open_frame` 与半关闭卡顿。
- [x] **`REV-P0-27`｜WireGuard 60s 重连回退宿主机网卡泄漏真实 IP 等三项问题** — 注入可重拨 underlay 工厂、发送 Type 4 确认 Keepalive、`AsyncMutex` 防并发启动竞态。
- [x] **`REV-P0-28`｜HTTP 入站剥离 `Transfer-Encoding` + H2 `CONNECT` 绕过流控** — 保留 `Transfer-Encoding` 并在 H2 写入前循环 `reserve_capacity` + `poll_capacity`。
- [x] **`REV-P0-29`｜Freedom 出站 UDP `select!` 提前取消下行** — 改为 `tokio::try_join!(uplink, downlink)` 完整支持 `downlink_only`。

### E. 传输层 Go 互通、内存 UB 与扩展服务数据完整性（7/7）

- [x] **`REV-P0-30`｜gRPC (`gun`) 客户端预等 `resp_fut` 与官方 Go 死锁** — 将 `ResponseFuture` 存入 `GunH2Stream` 在 `poll_read` 懒解析（已实测 `RS↔GO` 双向 gRPC 互通）。
- [x] **`REV-P0-31`｜mKCP `sending_next` 语义反转导致丢包卡死** — `sending_next` 写入本端 `send_una` 且收包不误删 `in_flight`（已实测 `RS↔GO` 双向 mKCP 互通）。
- [x] **`REV-P0-32`｜`sockopt/mod.rs` `cmsg_buf` 对齐 UB 与越界读风险** — 改为 `#[repr(C, align(8))] AlignedCmsgBuf` 并严格校验 `cmsg_len`。
- [x] **`REV-P0-33`｜`request` (`meek`/`mekya`) 缺 `X-Session-ID` 与 chunked 解码** — 采用 `URL_SAFE_NO_PAD` `X-Session-ID`、支持 chunked 与 `poll_shutdown`/`Drop`。
- [x] **`REV-P0-34`｜`headers::http` 单边响应配置流损坏与静态 `Date` 指纹** — 对称响应编解码并动态生成当前 UTC RFC 1123 `Date`。
- [x] **`REV-P0-35`｜TUN `PacketAddr` IPv6 类型码错位与 `pump_tcp_relays` 乱序写** — 复用 `v2ray_common::packetaddr`、补齐 `Stream` 模式并改为保序有界写入。
- [x] **`REV-P0-36`｜`BrowserForwarder` `BRIDGE_JS` `remote.onopen` 竞态丢首包** — 延迟至 `remote.onopen` 建连并双向缓冲早期消息。

---

## 三、 P1 级设计对齐、安全加固与代码去重清单（18/18 已修复）

- [x] **`REV-P1-01`**：`Router::{get_balancer_info, override_balancer_target}` 接入 live `DefaultRouter` 与 `Commander`（已通过 `v2ray api bi/bo` 实测）；`WebCommander` 复用服务白名单并按 `application/grpc*` 分流。
- [x] **`REV-P1-02`**：`Observatory::get_observation_for_tag` 跨 Crate 透传并在 `v2ray-app-router` 全部 3 种负载均衡策略接入 `observer_tag`。
- [x] **`REV-P1-03`**：为 `LinkAsyncStream` 补齐 `Drop` 关闭写端并中断读端。
- [x] **`REV-P1-04`**：`tls/mod.rs` 支持多证书 SAN/CN SNI 匹配并按监听器缓存 `Arc<rustls::ServerConfig>` 与共享 `issued_cache`。
- [x] **`REV-P1-05`**：gRPC / H2 / QUIC 连接池键含完整配置哈希、`Arc::ptr_eq` 驱逐与 stale 自动重试，对齐空 gRPC `//Tun`、H2 默认 host 与 QUIC 拒绝未知 `security_settings`。
- [x] **`REV-P1-06`**：mKCP 服务端 `TrySendError::Full` 不再误删活会话，补 30s 空闲清理。
- [x] **`REV-P1-07`**：Mode A 代理链直调 `OutboundManager::get_handler` 消除双重计费、空 `security_settings` 补默认 TLS、`dial_udp` 包裹 `StatCounterPacketConn`。
- [x] **`REV-P1-08`**：Dispatcher 嗅探接入 `strmatcher::to_domain` 校验，`RoutingContext::from_session` 优先使用 `route_target`。
- [x] **`REV-P1-09`**：DNS 补 60s 缓存清理、DoH `!is_closed()`、FakeDNS 按优先级选池、内部查询写入 `protocol` 标记。
- [x] **`REV-P1-10`**：全量补齐 9 项代理协议共性对齐（含 Hysteria2 每连接独立 `SharedBrutalRate` 与无竞态 varint `accept_bi` 分发、Dokodemo `fixed_port == 0` 兼容等）。
- [x] **`REV-P1-11`**：`reverse` 避免 `session_id` 回绕冲突、补 16s 空闲回收、关闭取消与 65535B/2048B UDP 分片修正。
- [x] **`REV-P1-12`**：`observatory` 改用真实 `tokio-rustls` HTTPS 探针并清理已删节点状态。
- [x] **`REV-P1-13`**：`subscription` 支持 HTTPS/chunked/重定向、60s 周期刷新、完整 WG/传输与 `restrict_tag_name`（见 `REV-CONFIRM-04`）。
- [x] **`REV-P1-14`**：`log` 挂载 `V2RayTracingLayer` 实现真实文件落盘与 `FollowLog` 流推送（见 `REV-CONFIRM-05`）。
- [x] **`REV-P1-15`**：`v2ray-cli` & `SandboxedFileSystem` 寻址优先级、多 `-d`、`.v5.json`、`tls`/`api` 子命令与规范退出码（见 `REV-CONFIRM-03`）。
- [x] **`REV-P1-16`**：`tun` 补 `O_NONBLOCK`、有界 `LISTEN` 池、UDP 过期清理与异步派发。
- [x] **`REV-P1-17`**：`Instance::new_with_fs` 失败路径清理与 `EmbeddedUdpSocket` 闭流恢复 + `Drop`。
- [x] **`REV-P1-18`**：`v2ray-distro` 可选 Crate 接入 `optional = true` / `dep:` 物理裁剪（已通过 `cargo check -p v2ray-distro --no-default-features` 验证）；补齐 V4 SS 下划线别名与 V5 `gdocsviewer` 保护。

---

## 四、 P2 级工程卫生与边界清理清单（8/8 已修复）

- [x] **`REV-P2-01`**：全 14 Crate `Cargo.toml` 未使用依赖全部清理（0 compiler warnings + 0 manifest warnings）。
- [x] **`REV-P2-02`**：`v2ray-proto/build.rs` 改用 `protox::Compiler::encode_file_descriptor_set()` 原生保留 `50000` 扩展；`unpack_any` 拒绝空 `type_url` 携非空载荷。
- [x] **`REV-P2-03`**：`v2ray-binding` 补 `#![forbid(unsafe_code)]` 并移除空 `cdylib`/`staticlib`。
- [x] **`REV-P2-04`**：`v2ray-common::strmatcher` 修复前导点重复匹配、非 LDH 子串回退与增量 `MphMatcherGroup::build()`。
- [x] **`REV-P2-05`**：`v2ray-app-router` 消除重复正则编译并修正 Starlark 字符 `len()` 与空 `split("")`；`v2ray-app-dns` 改用二分查找并校验 UDP 源地址。
- [x] **`REV-P2-06`**：`v2ray-app-dispatcher` 修复 QUIC 合包帧序与 HTTP/1.0 无 Host `NotMatched`。
- [x] **`REV-P2-07`**：`v2ray-conf/v4` 修复无括号 IPv6、`V4KcpConfig` 溢出保护与 DNS hosts 冒号键默认 `Full`。
- [x] **`REV-P2-08`**：`stats` 原子 `DashMap::entry` 与 `/proc/self/status` RSS、`v2ray-proxy` SS2022 `pad_len <= 900`、VLESS 校验、SOCKS `source` 与 Hysteria2 `Defragger` `order` 清理。

---

## 五、 Step 6 Linux 客户端-服务端与官方 Go `v2ray-core` v5.57.2 联调验证摘要

- **单元测试全量门禁**：`cargo test --workspace` **284 / 284 PASS**（0 failed，0 compiler warnings，0 manifest warnings）；`cargo check -p v2ray-distro --no-default-features` **PASS**；`cargo tree --edges normal | rg '(\bring\b|aws-lc|openssl|boring)'` **空输出（100% Pure Rust）**。
- **Linux 真机客户端-服务端 & Rust↔Go v5.57.2 双向联调矩阵**：**74 / 74 PASS（0 FAILED）**
  - **基础核心协议与传输矩阵（37/37 PASS）**：
    - **Rust ↔ Rust（16/16 PASS）**：VMess AEAD + TCP（SOCKS5 TCP 64KiB 半关闭/UDP + HTTP CONNECT/GET）、VMess WS + 0-RTT（`?ed=2048`）、VMess HTTPUpgrade、VMess gRPC（`gun`）、VMess H2 + TLS（Merkle 证书链钉扎 + 错误钉扎强制拒绝）、VMess mKCP + Seed、VMess QUIC（纯 Rust Quinn + AES-128-GCM）、VMess Mux（5 并发 TCP + UDP）、VLESS + TLS + 2D Fallback + `v2ray tls ping`、Trojan + TLS（TCP + UDP）、Shadowsocks（`aes-256-gcm` & `chacha20-ietf-poly1305`，TCP + UDP）、Shadowsocks 2022（`2022-blake3-aes-256-gcm`，TCP + UDP）、Hysteria2（QUIC + TLS + Brutal，TCP + UDP）、Routing + Blackhole + Stats + Commander gRPC API（`statsquery`/`statssys`/`bi`/`bo`/`addi`/`rmi`/`log`）、V5 JSON（`.v5.json`）$\rightarrow$ `test` $\rightarrow$ `convert` $\rightarrow$ Protobuf `run` 端到端。
    - **Rust 客户端 → Go v5.57.2 服务端（10/10 PASS）**：VMess TCP（TCP+UDP）、VMess WS、VMess gRPC（`gun`）、VMess mKCP+Seed、VLESS+TLS（TCP+UDP）、Trojan+TLS（TCP+UDP）、Shadowsocks `aes-256-gcm`（TCP+UDP）、VMess H2+TLS+Merkle Pin、VMess Mux（TCP+UDP）、Hysteria2（QUIC+TLS，TCP+UDP）。
    - **Go v5.57.2 客户端 → Rust 服务端（11/11 PASS）**：VMess TCP（TCP+UDP）、VMess WS、VMess gRPC（`gun`）、VMess mKCP+Seed、VLESS+TLS（TCP+UDP）、Trojan+TLS（TCP+UDP）、Shadowsocks `aes-256-gcm`（TCP+UDP）、VMess H2+TLS+Merkle Pin、VMess Mux（TCP+UDP）、Hysteria2（QUIC+TLS，TCP+UDP）、Go（V5 JSON）→ Rust Shadowsocks 2022（TCP+UDP）。
  - **4 项深度 Go 线级互通扩展矩阵（37/37 PASS）**：
    - **DTLS 1.2 PSK 全三套件（9/9 PASS）**：`ECDHE_PSK_AES_128_CBC_SHA256 (0xC037)`、`PSK_AES_128_GCM_SHA256 (0x00A8)`、`PSK_CHACHA20_POLY1305_SHA256 (0xCCAB)` 分别完成 `RS↔RS`、`RS→GO`（官方 `/tmp/v2ray-go` DTLS 服务端）与 `GO(pion/dtls/v3@v3.1.16)→RS` 双向 32KiB 实测。
    - **RRPIT over DTLS（6/6 PASS）**：`smux v1` 与 `smux v2` 分别完成 `RS↔RS`、`RS→GO`、`GO→RS` 双向 32KiB 实测。
    - **uTLS 线级 `ClientHello`（5/5 PASS）**：`chrome_auto`、`firefox_auto`、`safari_auto`、`randomized`、`chrome_auto + noSNI` 对接官方 Go TLS 服务端并经实时 TCP 抓包逐字节校验 GREASE、ALPS（`0x44cd`）、SCT（`0x0012`）、ECH GREASE（`0xfe0d`）、`RenegotiationInfo (0xff01)`、`CompressCertificate (0x001b)`、Firefox 双 KeyShare 与无 SNI。
    - **TLSMirror + `mirrorenrollment`（5/5 PASS）**：Rust ↔ Go `engineering tlsmirror-enrollment-link` CLI 双向交叉编解码互通、`RS↔RS`/`RS→GO`/`GO→RS` 真实 TLS 1.3 原站载体 + Bootstrap RoundTripper 认证全链路通行、错误密钥自动拒绝。
    - **VLite `vliteu` 官方 7 层协议（12/12 PASS）**：`Plain`、`Scramble`、`FEC`、`FullStack_Armor256`（`scramblePacket + enableFec + enableStabilization + enableRenegotiation + handshakeMaskingPaddingSize=256`）全部 4 种组合分别完成 `RS↔RS`、`RS→GO`、`GO→RS` 双向 SOCKS5 UDP Full-Cone 实测。
