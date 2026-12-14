# `v2-core` 全量 Code Review 问题与待确认清单（`review_todo.md`）

> **审查阶段**：Step 4（主 Agent 对照 `v2-doc/design/`、`v2-doc/analyze/` 与官方 Go `v2fly/v2ray-core` v5.57.2 源码全量 14 Crate 逐行审计）$\rightarrow$ **Step 5（等待人工确认）**  
> **前置确认基准**：已遵循 [`dev_todo.md`](./dev_todo.md) 全部 12 项已确认决策（均采用 Option A，含 `DEV-12` 合并纯 Rust QUIC Crypto 适配器）。  
> **审查范围**：全 Workspace 14 个 Crate、80,747 行 Rust 源码与 110 份 `.proto` 契约。

### 审查总览与已验证通过基线

| 审查维度 | 结论汇总 |
| :--- | :--- |
| **核心密码学与线格式基线（已逐比特核验通过）** | VMess AEAD（`CmdKey`、动态递归 `VmessNestedHmac`、AuthID、`18B Len` 在 `8B Nonce` 前、FNV-1a、响应 `SHA256[..16]`、ChaCha 双 MD5、`Shake128` 先 Padding 后 Mask、S2C `AuthenticatedLength` 怪癖、`CRC_64_XZ`）、VLESS、Trojan、经典 Shadowsocks、SS2022（BLAKE3 上下文、TCP vs UDP EIH、LE Nonce、`ct_eq` 回显 Salt）、SOCKS4/4a/5、WireGuard `Noise_IKpsk2`、WS vs HTTPUpgrade 0-RTT Base64 差异、mKCP 分片/加密格式、QUIC 单次 SHA256 混淆、TLS 级联 Merkle 链钉扎、UDS 108B 抽象填充、TLSMirror 96B PRK Expand-Only & XChaCha20 水印、QUIC Initial RFC 9001 嗅探器 —— **密码学与核心帧格式均逐比特对齐 Go 源码**。 |
| **本次 Review 新发现问题统计** | **P0 阻断/联调/安全/UB 缺陷：36 项**（其中 32 项直接影响联调、Go 互通、并发安全或沙箱边界）；**P1 设计对齐/去重/性能缺陷：18 项**；**P2 工程卫生/边界细节：8 项**；**需人工确认范围决策：5 项**。 |

---

## 一、 需人工确认的架构与修复范围决策项（5 项）

### [ ] `REV-CONFIRM-01`：本轮 Step 6 联调前的修复批次范围
- **背景**：本次深度审查共发现 **36 项 P0 缺陷**与 **18 项 P1 缺陷**（含已在 `dev_todo.md` 确认的 `DEV-12` QUIC Crypto 合并）。
- **待确认选项**：
  - **Option A（推荐）**：在进入 Step 6 Linux 联调验证前，**全量修复全部 36 项 P0 + 核心 P1 缺陷**（含 `DEV-12`、删除 `proxyman/mux.rs` 与 `v2ray-proxy/common.rs` 重复实现、`Commander` 接通真实 `Router`、TLS 缓存、DNS 缓存清理与 `quic://` 泄漏拦截等），确保架构与联调质量一次到位。
  - **Option B**：先仅修复直接阻断 Step 6 核心协议/传输/配置/路由/DNS 联调的 P0 缺陷（约 28 项）+ `DEV-12`，其余非核心 P1/P2 留待联调通过后再迭代。

### [ ] `REV-CONFIRM-02`：三项高阶冷门特性（`tlsmirror` / `rrpit` / `webrtc`）的 Go 跨端互通范围
- **背景**：
  - `v2ray-transport::tlsmirror`（`tlsmirror/mod.rs:637-687, 835-848`）：加密原语与水印已 100% 对齐 Go，但客户端发送 44B 合成 ClientHello 未完成真实 HTTPS 载体 TLS 握手；
  - `v2ray-transport::rrpit`（`rrpit/mod.rs:33-173`）：RaptorQ+Smux 逻辑完整，但当前采用自定义明文 `"RQ"` UDP 帧（未走 `DtlsudpChannel` DTLS 加密，未对齐 Go `rrpit` `PacketKind` 帧格式）；
  - `v2ray-app-services::webrtc`（`webrtc/mod.rs:530-696`）：当前采用自定义明文 UDP 帧，未引入 `str0m` 实现真实 ICE/DTLS/SCTP DataChannel 与信令交互。
  （注：`utls`/`dtls`/`vlite` 已在 `dev_todo.md` 确认采用 Option A 范围。）
- **待确认选项**：
  - **Option A（推荐）**：本轮先修复三者内部工程缺陷（`tlsmirror` MITM 载体 EOF 不误断隐蔽隧道、`rrpit` 满队列不误删活会话与 lane 跳过防阻塞、`webrtc` 端口开花收发稳健性），定位为 `v2-core <-> v2-core` 自洽可用，将对接 Go `tlsmirror`/`rrpit`/`str0m` 列为二期里程碑。
  - **Option B**：本轮立即深度重构 `tlsmirror`（真实载体 TLS 握手提取密钥）、`rrpit`（DTLS 承载 + Go 帧格式）并引入 `str0m` 重写 `webrtc`。

### [ ] `REV-CONFIRM-03`：`v2ray-cli` 参数、子命令与退出码的 Go v5 兼容粒度
- **关联发现**：`REV-P1-15`（`v2ray-cli/src/main.rs:9`, `commands/mod.rs:43-143`）
- **背景**：Go v5 CLI 常规错误退出码为 `1`（v4 为 `23`），`convert` 使用 `-i/-o` 指定格式输出到 stdout，`tls` 子命令为 `certChainHash`/`ping`/`cert`，`api` 还包含 `bi`/`bo`/`addi`/`addo`/`rmi`/`rmo`。
- **待确认选项**：
  - **Option A（推荐）**：修复全部寻址与格式 Bug（`V2RAY_LOCATION_CONFIG` 目录解析、多 `-d` 参数、`.v5.json` 识别、`<exe_dir>`/XDG 资产查找、点分环境变量）并补齐 `tls certChainHash` 别名、`api` 增删查子命令及规范退出码（常规错 `1`，`run` 配置错保留 `23` 兼容 systemd）。
  - **Option B**：仅修复配置寻址与 `.v5.json` 识别 Bug，保持现有精简 CLI 子命令集不变。

### [ ] `REV-CONFIRM-04`：`subscription` 远端 HTTPS 抓取与定时刷新
- **关联发现**：`REV-P1-13`（`v2ray-app-services/src/subscription/mod.rs:157-162, 872-880`）
- **背景**：当前 `fetch_document` 拒绝 `https://` URL 且不支持 `Transfer-Encoding: chunked`/HTTP 重定向，`start()` 未启动 60s 周期刷新与持久化落盘。
- **待确认选项**：
  - **Option A（推荐）**：本轮用纯 Rust `tokio-rustls` + `hyper`（已在工作区依赖中）补齐 `https://`、chunked 与 301/302 重定向抓取，并挂载 `CancellationToken` 管理的周期刷新循环。
  - **Option B**：暂保持当前仅支持明文 HTTP / 手动触发更新的实现。

### [ ] `REV-CONFIRM-05`：`log` 模块全局 `tracing_subscriber::Layer` 落盘与 `FollowLog` 打通
- **关联发现**：`REV-P1-14`（`v2ray-app-services/src/log/mod.rs:46-48, 160-171`）
- **背景**：当前 `LogService` 未安装自定义 `tracing_subscriber::Layer`，配置文件路径与 gRPC `FollowLog` 无法捕获各 Crate 产生的 `tracing::*` 日志。
- **待确认选项**：
  - **Option A（推荐）**：本轮实现热切换 Sink 的自定义 `tracing_subscriber::Layer`，将全工程 `tracing` 事件真实落盘并广播至 `FollowLog`，且缺失 `cfg.error` 时默认 `Console + Warning`（对齐 Go）。
  - **Option B**：暂保持标准 `tracing_subscriber::fmt` 控制台输出。

---

## 二、 P0 级必修复缺陷清单（36 项）

### A. 跨 Crate 配置契约、安全沙箱与格式探测（6 项）

- [ ] **`REV-P0-01`｜V4 Shadowsocks-2022 入站 `type_url` 错配（启动必失败）**
  - **位置**：[`crates/v2ray-conf/src/v4/proxies.rs:119-124`](crates/v2ray-conf/src/v4/proxies.rs) vs [`crates/v2ray-proxy/src/shadowsocks2022/mod.rs:1423-1426`](crates/v2ray-proxy/src/shadowsocks2022/mod.rs)
  - **问题**：V4 入站用 `pack_any(&dto.build(false)?)` 发出 `shadowsocks2022.ClientConfig`，而 `v2ray-proxy` 仅注册了 `shadowsocks2022.ServerConfig`，导致所有 V4 SS2022 入站启动报 `NotFound`。
  - **修复**：V4 入站改用 `pack_raw_any("v2ray.core.proxy.shadowsocks2022.ServerConfig", ...)`，同时在 `shadowsocks2022` 入站兼容注册 `ClientConfig` 别名。

- [ ] **`REV-P0-02`｜Hysteria2 传输层被双重包裹 TLS（100% 阻断联调）**
  - **位置**：[`crates/v2ray-transport/src/internet/mod.rs:165-206, 363-376, 410`](crates/v2ray-transport/src/internet/mod.rs) vs [`crates/v2ray-proxy/src/hysteria2/mod.rs:2442`](crates/v2ray-proxy/src/hysteria2/mod.rs)
  - **问题**：`is_builtin_security_aware_transport` 漏列 `"hysteria2"` / `"hy2"` / `"v2ray.core.transport.internet.hysteria2.Config"`，导致 `internet::dial_stream` / `listen_stream` 在已完成 QUIC+TLS 1.3 握手的 Hysteria2 流外再包第二层 TLS。
  - **修复**：在 `v2ray_core::TransportPlugin` 增加 `fn handles_own_security(&self) -> bool { false }`（或在白名单中补齐 `hysteria2`/`hy2`）。

- [ ] **`REV-P0-03`｜Restricted Mode 沙箱逃逸与任意宿主机文件读取（高危安全漏洞）**
  - **位置**：[`crates/v2ray-conf/src/geodata/mod.rs:153-187, 416-423`](crates/v2ray-conf/src/geodata/mod.rs)、[`crates/v2ray-conf/src/v4/proxies.rs:225-235`](crates/v2ray-conf/src/v4/proxies.rs)、[`crates/v2ray-conf/src/v4/mod.rs:294-377, 422-432`](crates/v2ray-conf/src/v4/mod.rs)
  - **问题**：① `read_asset_bytes` 当 `fs == None`（Restricted Mode 有意剥夺文件系统句柄）时反而回退执行 `std::fs::read` 直读宿主机任意路径（如 `ext:/etc/passwd:cn`）；② `resolve_asset_file_path` 对绝对路径和 `V2RAY_LOCATION_ASSET` 直接 `File::open` 绕过 `FileSystemCapability`；③ `v4/proxies.rs` `"wireguard"` 用 `if let Ok` 吞掉了 `V2Error::RestrictedMode` 落回非受限 DTO，且 `compile_v4_value` 未拒绝 `restricted == true`。
  - **修复**：`restricted == true` 拒绝 V4 入口；`geodata` 严禁在 `fs.is_none()` 时回退 `std::fs` 且严禁绕过 `Some(fs)`；`wireguard` 显式透传 `V2Error::RestrictedMode`。

- [ ] **`REV-P0-04`｜`"auto"` 配置格式探测将合法 V5 JSON（含 `.v5.json`）误按 V4 编译并静默丢字段**
  - **位置**：[`crates/v2ray-conf/src/lib.rs:26-43`](crates/v2ray-conf/src/lib.rs)、[`crates/v2ray-conf/src/v4/proxies.rs`](crates/v2ray-conf/src/v4/proxies.rs)、[`crates/v2ray-cli/src/commands/mod.rs:269-283, 298-305`](crates/v2ray-cli/src/commands/mod.rs)
  - **问题**：`"auto"` 先试 V4，而 V4 子 DTO 未开启 `#[serde(deny_unknown_fields)]`，导致包含 V5 专属字段的配置静默被 V4 吞并为空值；CLI 用 `p.extension()` 无法识别 `.v5.json`，多文件合并也硬编码走 V4。
  - **修复**：V4 子 DTO 开启未知字段校验/V5 判别字段拦截；CLI 优先识别 `.v5.json`/`.v5.jsonc` 后缀，多文件 `-f auto` 改经 `registry.load_config("auto", ...)`。

- [ ] **`REV-P0-05`｜V5 `streamSettings.transport` 的 `#FullMessageName` 转义保留前导 `#`**
  - **位置**：[`crates/v2ray-conf/src/v5/mod.rs:1012-1026`](crates/v2ray-conf/src/v5/mod.rs)
  - **问题**：`transport_original_name` 用未剥离 `#` 的原始字符串查表失败，导致 `StreamConfig.protocol_name` 带着 `#` 前缀，运行期报 `NotFound`。
  - **修复**：使用 `strip_type_url(&transport_any.type_url)` 查表并剥离前导 `#`。

- [ ] **`REV-P0-06`｜V5 `commander` 缺失官方短名 `"subscriptionmanager"` 与 `"instmanservice"`**
  - **位置**：[`crates/v2ray-app-services/src/commander/mod.rs:1156-1161`](crates/v2ray-app-services/src/commander/mod.rs) vs [`crates/v2ray-conf/src/v5/protoext_catalog.rs:94-96`](crates/v2ray-conf/src/v5/protoext_catalog.rs)
  - **修复**：在 `convert_simplified_commander` 补齐 `"subscriptionmanager" | "subscriptionmanagerservice"` 与 `"instmanservice"`。

### B. 数据面编排、管道与路由/GeoData（9 项）

- [ ] **`REV-P0-07`｜非 PacketAddr UDP 出站拨号误建 TCP 套接字（阻断全部单目标 UDP 转发！）**
  - **位置**：[`crates/v2ray-app-proxyman/src/outbound/mod.rs:347-354`](crates/v2ray-app-proxyman/src/outbound/mod.rs) $\rightarrow$ [`crates/v2ray-transport/src/internet/mod.rs:344-361`](crates/v2ray-transport/src/internet/mod.rs)（对标 Go `transport/internet/dialer.go:35-65`）
  - **问题**：`internet::dial_stream` 仅看 `stream_config.protocol_name`（默认 `"tcp"`），无视 `dest.network == Network::Udp`，导致 Freedom/Shadowsocks/SS2022/SOCKS5/DNS 出站及代理 UDP DNS 全部拨号 TCP。
  - **修复**：在 `internet::dial_stream`（与 `OutboundDialerCore::dial`）中，当 `dest.network == Network::Udp` 且未配置专用非 TCP 传输时，路由至 `"udp"` 传输插件（`UdpTransport::dial_stream`）。

- [ ] **`REV-P0-08`｜Unix 域套接字入站未显式设 `"domainsocket"` 时静默绑定 TCP `0.0.0.0:0`**
  - **位置**：[`crates/v2ray-app-proxyman/src/inbound/mod.rs:426-433, 806-825`](crates/v2ray-app-proxyman/src/inbound/mod.rs)（对标 Go `app/proxyman/inbound/worker.go:503`）
  - **修复**：`StreamWorker` 在 `network == Network::Unix` 时（及 `internet::listen_stream` 在 `bind_addr.network == Network::Unix` 时）强制选用 `"domainsocket"` 传输。

- [ ] **`REV-P0-09`｜`UdpWorker::start` 启动竞态丢弃首批入站 UDP 包**
  - **位置**：[`crates/v2ray-app-proxyman/src/inbound/mod.rs:553-558, 677-686`](crates/v2ray-app-proxyman/src/inbound/mod.rs) $\rightarrow$ [`crates/v2ray-transport/src/udp/mod.rs:188`](crates/v2ray-transport/src/udp/mod.rs)
  - **问题**：`listen_datagram` 先起收包协程再返回 `packet_conn`，在 `packet_conn_holder` 赋值前到达的包被静默丢弃。
  - **修复**：在 `listen_datagram` 起收包循环前完成共享回写句柄绑定（或向回调直接传入 `Arc<dyn PacketConn>`）。

- [ ] **`REV-P0-10`｜`proxyman/src/mux.rs` 持 `DashMap` 同步分片锁跨 `.await` 死锁（且与 `v2ray-common::mux` 重复 1,460 行）**
  - **位置**：[`crates/v2ray-app-proxyman/src/mux.rs:529-538, 777-786`](crates/v2ray-app-proxyman/src/mux.rs)
  - **问题**：持有 `DashMap` 读锁跨越 `write_multi_buffer(mb).await` 在背压下永久死锁；同时该重复实现还缺少 16s 空闲回收、`9527` 端口校验、并发上限校验与 XUDP/分片逻辑。
  - **修复**：删除 `proxyman/src/{mux.rs, packet_addr.rs}` 重复实现，直接复用 `v2ray_common::mux` 与 `v2ray_common::packetaddr`（在修复 `REV-P0-13` 之后）。

- [ ] **`REV-P0-11`｜`OutboundDialerCore::dial` 在 `domain_strategy != AsIs` 时过早将 `dest.address` 覆写为 IP，破坏 TLS/WS/H2/QUIC SNI 并致 Mode B 本地 DNS 泄漏**
  - **位置**：[`crates/v2ray-app-proxyman/src/outbound/mod.rs:337-354`](crates/v2ray-app-proxyman/src/outbound/mod.rs)（对标 Go `app/proxyman/outbound/handler.go:241-250`）
  - **修复**：保留 `dest.address` 原域名供 TLS SNI / WS `Host` / H2 `:authority` 使用，将解析目标 IP 延后至底层系统套接字拨号阶段，并在 Mode B（`transport_layer_proxy == true`）跳过本地解析。

- [ ] **`REV-P0-12`｜`CachedReader::into_pipe_reader` 与 `metered_pipe` 不反向传播下游 `interrupt()`（半开挂起与协程泄漏）**
  - **位置**：[`crates/v2ray-app-dispatcher/src/cached_reader/mod.rs:124-151`](crates/v2ray-app-dispatcher/src/cached_reader/mod.rs)、[`crates/v2ray-app-dispatcher/src/stats/mod.rs:48-82`](crates/v2ray-app-dispatcher/src/stats/mod.rs)
  - **修复**：为 `PipeWriter` 增加关闭/中断唤醒通知并在中继协程 `tokio::select!` 监听反向中断上游（或直接在 `PipeInner` 内联前缀块与计数回调，消除多余中继协程）。

- [ ] **`REV-P0-13`｜`PipeInner` 单一 `writer_waker` 被并发 Mux 写者覆盖导致永久死锁**
  - **位置**：[`crates/v2ray-common/src/pipe.rs:49, 154-161`](crates/v2ray-common/src/pipe.rs)、[`crates/v2ray-common/src/mux/{client.rs:176, server.rs:41}`](crates/v2ray-common/src/mux/client.rs)
  - **修复**：将 `writer_waker` 升级为 `SmallVec<[Waker; 4]>` 在排空/关闭时全量唤醒，同时在 `MuxClientWorker` / `MuxServerWorker` 通过单写通道或异步互斥锁串行化主干帧写入（兼防跨帧字节交错）。

- [ ] **`REV-P0-14`｜V5 `SimplifiedConfig` 路由与 DNS 转换器从未加载 `geoip.dat` / `geosite.dat`**
  - **位置**：[`crates/v2ray-app-router/src/lib.rs:343-399`](crates/v2ray-app-router/src/lib.rs)、[`crates/v2ray-app-dns/src/lib.rs:765-850`](crates/v2ray-app-dns/src/lib.rs)（对标 Go `app/router/router.go:180-249`, `app/dns/dns.go:422-457`）
  - **问题**：V5 路由的 `geoip:cn` 恒不匹配、`geoip:!cn` 恒匹配全球所有 IP、`geosite:*` 与 V5 DNS `expectIPs`/`geoDomain` 全部失效。
  - **修复**：在 V5 简化转换器/构建期接入 GeoData 加载（含 `@attr` 过滤与内置 `geoip:private` 兜底）。

- [ ] **`REV-P0-15`｜全局 GeoIP 缓存键忽略 `file_path` 导致自定义 `.dat` 与默认 `geoip.dat` 互相污染**
  - **位置**：[`crates/v2ray-app-router/src/geoip/mod.rs:236-265`](crates/v2ray-app-router/src/geoip/mod.rs)（对标 Go `app/router/router.go:206-210`）
  - **修复**：缓存键包含 `(file_path, code)` 或对非默认 `file_path` 跳过全局简称缓存。

### C. DNS 死锁、崩溃与单飞投毒（4 项）

- [ ] **`REV-P0-16`｜本地/代理域名 DNS 服务器（`https+local://dns.google` 等）忽略 `skip_dns_resolve` 导致无限自递归死锁**
  - **位置**：[`crates/v2ray-app-dns/src/transport/mod.rs:76-85`](crates/v2ray-app-dns/src/transport/mod.rs) $\rightarrow$ [`crates/v2ray-transport/src/sockopt/mod.rs:50-65`](crates/v2ray-transport/src/sockopt/mod.rs)
  - **修复**：`dial_local_tcp` 直调 OS 解析（`tokio::net::lookup_host`）；`sockopt::resolve_destination_addrs` 检查 `ctx.content.skip_dns_resolve` 为真时直接走 OS 解析不重入 `DnsClient`。

- [ ] **`REV-P0-17`｜`doq_crypto.rs` 调用 `rustls-rustcrypto` ChaCha20 QUIC 解密必 Panic + `quic://` 静默本地泄漏 DNS（合并执行 `DEV-12`）**
  - **位置**：[`crates/v2ray-app-dns/src/transport/doq_crypto.rs:468-475, 519-522`](crates/v2ray-app-dns/src/transport/doq_crypto.rs)、[`crates/v2ray-app-dns/src/lib.rs:359-364`](crates/v2ray-app-dns/src/lib.rs)
  - **问题**：① `rustls-rustcrypto-0.0.2-alpha/src/quic.rs:97-106` 解密截断 16B 后 `copy_from_slice` 必 Panic；② `doq_crypto.rs` 含 996 行手写查表 AES（侧信道风险）、缺 `TLS_AES_256_GCM_SHA384`、硬编码 reset key 且非常量时间比对；③ 接受 `"quic://"` 却直连本地 UDP 导致静默 DNS 泄漏。
  - **修复**：删除 `doq_crypto.rs`，在 `v2ray-transport::quic` 统一导出经 RustCrypto `aes-gcm`/`chacha20poly1305` (`decrypt_in_place_detached`) 加固的纯 Rust QUIC Crypto 适配器供 `v2ray-transport`、`v2ray-app-dns` 与 `v2ray-proxy` 共享（落盘 `DEV-12`）；严格仅允许 `quic+local://`（对标 Go `nameserver.go:71`）。

- [ ] **`REV-P0-18`｜独立 `FakeDnsPool` App 与 `"servers": ["fakedns"]` 并存导致 FakeDNS 脑裂**
  - **位置**：[`crates/v2ray-app-dns/src/lib.rs:511-540, 878-888`](crates/v2ray-app-dns/src/lib.rs)（对标 Go `app/dns/nameserver.go:61-62`）
  - **修复**：未在 `DnsConfig` 内联指定池时，优先复用实例中已注册的 `dyn FakeDnsEngine`，消除双池割裂。

- [ ] **`REV-P0-19`｜`CachedTransportResolver` Singleflight 调用方取消导致 `inflight` 永久泄漏与超时投毒**
  - **位置**：[`crates/v2ray-app-dns/src/cache/mod.rs:380-428`](crates/v2ray-app-dns/src/cache/mod.rs)
  - **修复**：将上游查询 `tokio::spawn` 为独立任务并通过 Drop Guard 清理 `inflight` 键，隔离单个调用方取消。

### D. 代理协议 Go 互通、并发安全与数据完整性（10 项）

- [ ] **`REV-P0-20`｜VMess/VLESS/Trojan/SS/SS2022 上行 EOF 提前调用 `c_write.shutdown()` 撕断 WebSocket / mKCP 下行**
  - **位置**：[`vmess/mod.rs:671,859`](crates/v2ray-proxy/src/vmess/mod.rs)、[`vless/mod.rs:447,586`](crates/v2ray-proxy/src/vless/mod.rs)、[`trojan/mod.rs:524,608`](crates/v2ray-proxy/src/trojan/mod.rs)、[`shadowsocks/mod.rs:685,1066`](crates/v2ray-proxy/src/shadowsocks/mod.rs)、[`shadowsocks2022/mod.rs:865,1207`](crates/v2ray-proxy/src/shadowsocks2022/mod.rs)、[`common.rs:982`](crates/v2ray-proxy/src/common.rs)
  - **问题**：`WsStream::poll_shutdown` 发 WS Close 帧、`MkcpStream::poll_shutdown` 发 Close 命令，导致短请求半关闭立即断掉整条隧道响应。
  - **修复**：代理层上行 EOF 仅 `flush()` 并收紧 `downlink_only` 定时器（VMess 已发加密 0 长度 EOF 块），不在代理传输流上调用破坏全双工的 `shutdown()`（同时确保 WS/mKCP 仅在双向结束或显式关闭时发 Close）。

- [ ] **`REV-P0-21`｜`v2ray-proxy/src/common.rs` 重复 `BloomRing` 满载误判率达 57.1%**
  - **位置**：[`crates/v2ray-proxy/src/common.rs:696-700, 750-773`](crates/v2ray-proxy/src/common.rs)、[`shadowsocks/mod.rs:385`](crates/v2ray-proxy/src/shadowsocks/mod.rs)
  - **修复**：删除 `v2ray-proxy/src/common.rs` 重复反重放/地址/PacketAddr 实现，全面复用 `v2ray_common::antireplay`（并对齐 Go 仅在 TCP 应用 `iv_check`，不向反重放过滤器插入本端发出的 UDP Salt）。

- [ ] **`REV-P0-22`｜`InboundUdpRelay` 每包 `tokio::spawn` 导致 UDP 下行乱序、协程泄漏与 Trojan UDP 提前断连**
  - **位置**：[`crates/v2ray-proxy/src/common.rs:425-570`](crates/v2ray-proxy/src/common.rs)、[`trojan/mod.rs:382-413`](crates/v2ray-proxy/src/trojan/mod.rs)、[`shadowsocks/mod.rs:727-769`](crates/v2ray-proxy/src/shadowsocks/mod.rs)、[`shadowsocks2022/mod.rs:912-963`](crates/v2ray-proxy/src/shadowsocks2022/mod.rs)、[`socks/mod.rs:513-587`](crates/v2ray-proxy/src/socks/mod.rs)
  - **修复**：为 `InboundUdpRelay` 增加子 `CancellationToken` + `Drop` 清理、失效流驱逐、单写者有界 `mpsc` 队列保序写回，以及 Trojan UDP 上行 EOF 后等待 `downlink_only`。

- [ ] **`REV-P0-23`｜Hysteria2 死代码 ALPN 误协商 `"h2"`（100% 与 Go 握手失败）+ 丢弃 HTTP/3 控制流触发 `H3_CLOSED_CRITICAL_STREAM`**
  - **位置**：[`crates/v2ray-proxy/src/hysteria2/mod.rs:2289-2293, 2338-2341, 2550-2556, 2615-2620`](crates/v2ray-proxy/src/hysteria2/mod.rs)
  - **修复**：当 `tls_cfg.next_protocol` 为空时无条件强制设置 `alpn_protocols = vec![b"h3".to_vec()]`；在客户端 `PooledHy2Client` 与服务端连接协程内全程持有 HTTP/3 控制 `SendStream`，并派生 `accept_uni()` 接收对端控制流。

- [ ] **`REV-P0-24`｜Shadowsocks 首块 AEAD 漏检内层 `io::Result` 且未拒绝 0 长度 / `> 0x3FFF` 帧**
  - **位置**：[`crates/v2ray-proxy/src/shadowsocks/mod.rs:311, 552, 572-584`](crates/v2ray-proxy/src/shadowsocks/mod.rs)
  - **修复**：正确 `match` 外层超时与内层 `io::Result`；显式拒绝 `raw_len == 0 || raw_len > 0x3FFF`。

- [ ] **`REV-P0-25`｜Shadowsocks 2022 四重 P0（>65KB 首包失败、验签前无界重放 OOM DoS、空响应 EOF 误判、UDP `clear()` 清空反重放与单 `active_ctx` 串包）**
  - **位置**：[`crates/v2ray-proxy/src/shadowsocks2022/mod.rs:404-406, 469, 724-753, 898-955, 1015-1031, 1177-1187`](crates/v2ray-proxy/src/shadowsocks2022/mod.rs)
  - **修复**：首包切片至 `<= 8192B` 其余按正文块发；改用有界 `v2ray_common::antireplay::ReplayFilter` 且移至 `fixed_enc` AEAD 验签通过后插入；出站首字节 `UnexpectedEof` 视作干净 EOF；UDP 按 `(user_psk_id, client_sid)` 建 LRU/TTL 会话表维护独立 `server_sid`/`tx_pkt_id`/滑窗。

- [ ] **`REV-P0-26`｜VLite 真实 UDP 运行期帧不匹配（Outbound 发裸包 vs Inbound 期望 2B 长度前缀）**
  - **位置**：[`crates/v2ray-proxy/src/vlite/mod.rs:867-869, 932, 950-959, 1043-1049, 1108-1135`](crates/v2ray-proxy/src/vlite/mod.rs)
  - **修复**：`VliteInbound::process` 在 `Network::Udp` 下直接读写裸 UDP 包（与 `UdpSessionStream` 一致），消除重复 `open_frame`、`sessions.clear()` 与 600s 半关闭卡顿。

- [ ] **`REV-P0-27`｜WireGuard 60s 重连静默回退宿主机网卡泄漏真实 IP + 缺失握手确认 Keepalive + 并发启动竞态**
  - **位置**：[`crates/v2ray-proxy/src/wireguard/mod.rs:508-518, 1860-1866, 2057-2105, 2166-2189`](crates/v2ray-proxy/src/wireguard/mod.rs)
  - **修复**：为 `ReconnectingWgUnderlay` 注入可重拨的代理/逻辑拨号工厂，严禁回落 `SystemUdpFactory`；收到 Type 2 且无排队 L3 包时发送空 Type 4 确认 Keepalive；`ensure_shared_session` 加 `AsyncMutex` 防并发重复启动。

- [ ] **`REV-P0-28`｜HTTP 入站剥离 `Transfer-Encoding` 致分块正文损坏/走私 + H2 `CONNECT` 出站绕过流控**
  - **位置**：[`crates/v2ray-proxy/src/http/mod.rs:54, 343, 353-359, 628-659`](crates/v2ray-proxy/src/http/mod.rs)
  - **修复**：原始转发路径不得剥离 `"transfer-encoding"`；H2 `CONNECT` 写入前循环调用 `reserve_capacity` + `poll_capacity` 按授权窗口切片发送。

- [ ] **`REV-P0-29`｜Freedom 出站 UDP `select!` 在上行 EOF 时立即取消下行导致丢包**
  - **位置**：[`crates/v2ray-proxy/src/freedom/mod.rs:220-225, 352-357`](crates/v2ray-proxy/src/freedom/mod.rs)
  - **修复**：两处 UDP 转发均改为 `tokio::try_join!(uplink, downlink)`（与 TCP 分支 `:318-323` 一致），确保 `downlink_only` 生效等待回包。

### E. 传输层 Go 互通、内存 UB 与扩展服务数据完整性（7 项）

- [ ] **`REV-P0-30`｜gRPC (`gun`) 客户端预等 `resp_fut` 与官方 Go `v2ray-core` 100% 相互死锁**
  - **位置**：[`crates/v2ray-transport/src/grpc/mod.rs:438-446`](crates/v2ray-transport/src/grpc/mod.rs)（对标 Go `transport/internet/grpc/dial.go:72`, `hub.go:30-35`）
  - **修复**：将 `h2::client::ResponseFuture` 存入 `GunH2Stream` 延后至 `AsyncRead::poll_read` 懒解析，发出请求后立即返回可写流。

- [ ] **`REV-P0-31`｜mKCP `sending_next` 语义反转导致 ARQ 丢包卡死**
  - **位置**：[`crates/v2ray-transport/src/mkcp/mod.rs:722-726, 795, 846, 901, 916, 929`](crates/v2ray-transport/src/mkcp/mod.rs)（对标 Go `transport/internet/kcp/{sending,receiving,connection}.go`）
  - **修复**：`DataSegment`/`CmdOnlySegment` 的 `sending_next` 写入本端 `send_una`（而非 `recv_next`/`next_sn`）；收到 `DataSegment` 仅用于清理 `acklist`，绝不删本地 `in_flight`。

- [ ] **`REV-P0-32`｜`sockopt/mod.rs` `unsafe` `cmsg_buf` 对齐 UB 与越界读取风险**
  - **位置**：[`crates/v2ray-transport/src/sockopt/mod.rs:568, 586-614`](crates/v2ray-transport/src/sockopt/mod.rs)
  - **修复**：`cmsg_buf` 改为 `#[repr(C, align(8))]`（或 `[usize; 16]`），读 `CMSG_DATA` 前严格校验 `cmsg.cmsg_len >= CMSG_LEN(size_of::<sockaddr_in/6>())`。

- [ ] **`REV-P0-33`｜`request` (`meek`/`mekya`) 缺少 `X-Session-ID` 头与 `Transfer-Encoding: chunked` 解码**
  - **位置**：[`crates/v2ray-transport/src/request/mod.rs:348-380, 460-462, 517-647`](crates/v2ray-transport/src/request/mod.rs)（对标 Go `httprt/httprt.go:66-74, 136-166`）
  - **修复**：改用 `X-Session-ID: URL_SAFE_NO_PAD(tag)`，支持 `Transfer-Encoding: chunked`（或基于 `hyper`），重连保留在途 `body` 与 `host_override` SNI，`poll_shutdown`/`Drop` 正确关闭通道。

- [ ] **`REV-P0-34`｜`headers::http` 单边 `request` 配置流损坏 + 固定 2026 `Date` DPI 指纹**
  - **位置**：[`crates/v2ray-transport/src/headers/mod.rs:371, 425-426, 489-493`](crates/v2ray-transport/src/headers/mod.rs)
  - **修复**：客户端与服务端对 `cfg.response` 保持严格对称，并动态格式化当前 UTC RFC 1123 `Date`。

- [ ] **`REV-P0-35`｜TUN `PacketAddr` IPv6 类型码错位（`0x03` vs `0x02`）+ `pump_tcp_relays` 乱序/截断写**
  - **位置**：[`crates/v2ray-app-services/src/tun/mod.rs:124-180, 518-530, 583-598`](crates/v2ray-app-services/src/tun/mod.rs)
  - **修复**：删除重复编解码改调 `v2ray_common::packetaddr` 并补齐 `PacketAddrType::Stream`；消除每块 `tokio::spawn`，改用保序有界背压写入并在刷净后才 `close()` 上行。

- [ ] **`REV-P0-36`｜`BrowserForwarder` `BRIDGE_JS` 在 `remote.readyState === 0` 时丢弃代理握手首包**
  - **位置**：[`crates/v2ray-app-services/src/browserforwarder/mod.rs:47-62`](crates/v2ray-app-services/src/browserforwarder/mod.rs)
  - **修复**：改为在 `remote.onopen` 后再建 `back` 连接（并对早期消息做双向队列缓存至双端就绪后冲刷）。

---

## 三、 P1 级设计对齐、安全加固与代码去重清单（18 项）

- [ ] **`REV-P1-01`｜`Commander` `OverrideBalancerTarget` 与 live `Router` 脱节 + `WebCommander` 权限越界**
  - `v2ray-core/src/features.rs:110` 增加 `get_balancer_info` / `override_balancer_target` 接入 `DefaultRouter`；`WebCommander` 复用 `Commander` 的服务白名单并按 `Content-Type: application/grpc*` 分流，避免 `/` 覆盖静态资源。
- [ ] **`REV-P1-02`｜`MultiObservatory` 的 `observerTag` 跨 Crate 透传**
  - `v2ray-core::Observatory` 增加 `get_observation_for_tag(tag)` 供 `v2ray-app-router` 各负载均衡策略按 `observer_tag` 查询。
- [ ] **`REV-P1-03`｜`LinkAsyncStream` 缺失 `Drop` 导致对端永久挂死**
  - `v2ray-common/src/pipe.rs:208-301` 补 `impl Drop for LinkAsyncStream { writer.close(); reader.interrupt(); }`。
- [ ] **`REV-P1-04`｜`tls/mod.rs` 丢弃多静态证书且每连接重建 `ServerConfig` / 空 `issued_cache`**
  - `v2ray-transport/src/tls/mod.rs:1101, 1250` 按 SAN/CN 索引多证书并按监听器缓存 `Arc<rustls::ServerConfig>` 与共享 `issued_cache`。
- [ ] **`REV-P1-05`｜gRPC / H2 / QUIC 连接池键碰撞、驱动退出误删新连接与协议细节对齐**
  - 池键纳入安全/传输配置哈希；退出用 `remove_if(Arc::ptr_eq)`；stale `send_request` 自动驱逐重试一次；对齐空 gRPC `service_name` (`"//Tun"`)、H2 默认 host (`"www.example.com"`) 与 QUIC 拒绝未知 `security_settings`（不静默 `allow_insecure`）。
- [ ] **`REV-P1-06`｜mKCP 服务端 `TrySendError::Full` 误删活会话与 30s 空闲泄漏**
  - `mkcp/mod.rs:1093-1100` 仅在 `Closed` 时删除并增加 30s 空闲超时清理。
- [ ] **`REV-P1-07`｜Mode A 代理链双重计费用户流量 + 空 `security_settings` 跳过默认 TLS + `dial_udp` 漏计出站流量**
  - `proxyman/src/outbound/mod.rs:223-292, 359-366` Mode A 优先直调 `OutboundManager::get_handler`、空设置传 `Any::default()`、`dial_udp` 包裹 `StatCounterPacketConn`。
- [ ] **`REV-P1-08`｜Dispatcher 嗅探缺 `strmatcher::to_domain` 校验 + `route_only` 域名覆写被 `RoutingContext::from_session` 忽略**
  - `dispatcher/src/lib.rs:431-444` 接入 `to_domain`；`RoutingContext::from_session` 优先采用 `outbound.route_target`。
- [ ] **`REV-P1-09`｜DNS 缓存无界增长、DoH 并发驱逐健康连接、FakeDNS 忽略按域选池与内部查询缺 `protocol` 标记**
  - `v2ray-app-dns`: 挂载 60s `evict_expired()` 定时任务；DoH 改判 `!sender.is_closed()`；`as_fake_dns` 按 `sort_client_indices` 选池；`build_dns_session_ctx` 写入 `"dns"`/`"tls"`。
- [ ] **`REV-P1-10`｜代理协议共性对齐（Hysteria2 服务端 `CC-RX` 与 `accept_bi` 竞态、VMess UDP 首包粘包/截断、Dokodemo 双栈 IPv4-mapped TPROXY、WireGuard `AllowedIPs` 校验、DNS 透传 UDP 卡顿、Loopback 重置 `ctx.content`、HTTP 保持连接/H2 池驱逐、Trojan PacketAddr EOF 定时器、Freedom PacketAddr 双栈绑定）**
  - 对应 `crates/v2ray-proxy/src/{hysteria2,vmess,dokodemo,wireguard,dns,loopback,http,trojan,freedom}/mod.rs`。
- [ ] **`REV-P1-11`｜`reverse` `session_id` 回绕撞毁控制信道 `id=1`、无 16s 空闲回收、UDP 8192B 分片错误**
  - `v2ray-app-services/src/reverse/mod.rs` 复用 `v2ray_common::mux`（或修复 `next_id`、空闲回收、关闭取消与 2048B UDP 分片）。
- [ ] **`REV-P1-12`｜`observatory` HTTPS 探针将 TLS Alert `0x15` 误判存活 & `BurstObserver` 不清理已删节点**
  - `v2ray-app-services/src/observatory/mod.rs` 改用真实 `tokio-rustls` + HTTP `HEAD`/`GET` 探活并清理已移除出站结果。
- [ ] **`REV-P1-13`｜`subscription` 支持 `https://` / chunked / 重定向、60s 周期刷新、受限模式 WireGuard 字段补齐与 `restrict_tag_name`**（见 `REV-CONFIRM-04`）。
- [ ] **`REV-P1-14`｜`log` 挂载自定义 `tracing_subscriber::Layer` 真实落盘与 `FollowLog` 流推送**（见 `REV-CONFIRM-05`）。
- [ ] **`REV-P1-15`｜`v2ray-cli` & `SandboxedFileSystem` 寻址优先级、`V2RAY_LOCATION_CONFIG` 目录解析、多 `-d`、退出码与子命令补齐**（见 `REV-CONFIRM-03`）。
- [ ] **`REV-P1-16`｜`tun` `preopened_fd` 补 `O_NONBLOCK`、消除每次 accept 泄漏 `LISTEN` 套接字、UDP 流过期清理及异步派发不阻塞收包循环**。
- [ ] **`REV-P1-17`｜`v2ray-core` `Instance::new_with_fs` 失败路径清理资源 + `EmbeddedUdpSocket` 闭流自动恢复与 `Drop` 清理**。
- [ ] **`REV-P1-18`｜`v2ray-distro` 可选 Crate 真正接入 `optional = true` / `dep:` 物理裁剪 + V4 SS 下划线别名（`aes_128_gcm` 等）+ V5 `gdocsviewer` 未注册保护**。

---

## 四、 P2 级工程卫生与边界清理清单（8 项）

- [ ] **`REV-P2-01`**：清理 14 个 Crate `Cargo.toml` 中的全部未使用依赖告警（达成 0 compiler warnings + 0 manifest warnings）。
- [ ] **`REV-P2-02`**：`v2ray-proto/build.rs` 改用 `protox::Compiler::encode_file_descriptor_set()` 原生保留 `50000` 扩展；`unpack_any` 不再对空 `type_url` 放行。
- [ ] **`REV-P2-03`**：`v2ray-binding` 补 `#![forbid(unsafe_code)]`，并在添加 C-ABI/UniFFI 前移除空 `cdylib`/`staticlib` 声明。
- [ ] **`REV-P2-04`**：`v2ray-common::strmatcher` 修复前导点重复匹配、非 LDH 子串冲突与重复 `build()` 哈希归零。
- [ ] **`REV-P2-05`**：`v2ray-app-router` 移除 `LeastLoadStrategy` 重复正则编译，统一 Starlark `len()` 字符索引与空 `split("")` 报错；`v2ray-app-dns` 复用 `IpRangeSet` 二分查找并校验 UDP 回复源地址。
- [ ] **`REV-P2-06`**：`v2ray-app-dispatcher` 修复 QUIC 合包短帧顺序与 HTTP/1.0 无 Host 200ms 空等。
- [ ] **`REV-P2-07`**：`v2ray-conf/v4` 修复无括号 IPv6 `split_host_port_valid`、`V4KcpConfig` 乘法溢出保护、DNS hosts 带冒号键默认 `Full`。
- [ ] **`REV-P2-08`**：`v2ray-app-services` `stats` 改用 `DashMap::entry` 消除 TOCTOU，`GetSysStats` 动态取 `sysconf(_SC_PAGESIZE)`，`v2ray-proxy` 补 SS2022 `pad_len <= 900`、VLESS `encryption == "none"` 与精确路径回落、SOCKS `source` 字段与 Hysteria2 `Defragger` `order` 清理。
