# v2-core — 100% Pure-Rust Replication of `v2fly/v2ray-core` (v5.57.2)

`v2-core` is a 100% pure-Rust, memory-safe, zero-C/C++-FFI replication of [`v2fly/v2ray-core`](https://github.com/v2fly/v2ray-core) (v5.57.2), designed for full configuration compatibility (V4 JSON/YAML/TOML multi-file merge + V5 Protobuf reflection `50000` custom extensions & Restricted Mode), wire-level protocol interoperability, and gRPC control-plane parity.

## Engineering Principles

1. **100% Pure Rust (Zero C/C++ Dependencies)**: No OpenSSL, BoringSSL, `ring`, `aws-lc-rs`, or C++ `protoc` required (`protox` + RustCrypto + `rustls-rustcrypto` + `smoltcp` + `etherparse`).
2. **Strict Ownership DAG**: `Instance(Arc<InstanceKernel>)` owns the sole strong root; all internal features and handlers hold `InstanceHandle(Weak<InstanceKernel>)` to prevent reference cycles across `instman` child instances and hot-unloaded handlers.
3. **Source-Truth Wire Parity**: Strictly aligned with `v2fly/v2ray-core` v5.57.2 wire encodings, KDF quirks, and transport behaviors.

## Cargo Workspace & Module Directory Map

| Architecture Module | Crate Path | Key Submodules & Responsibilities |
| :--- | :--- | :--- |
| **Module 1: Microkernel & Feature Contracts** | `crates/v2ray-proto` | Pure-Rust `protox` compilation of all 110 V2Ray v5 `.proto` files, `FILE_DESCRIPTOR_SET`, `types.v2fly.org/` `Any` helpers |
| | `crates/v2ray-core` | `InstanceKernel`, `InstanceHandle`, `RequireDeps` re-entrant fixpoint DI, `Feature` traits, 4-tier `RootEnv`/`AppEnv`/`ProxyEnv`/`TransportEnv`, `ScopedTransientStorage`, `DeferredPersistentStorage`, `ComponentRegistry` |
| **Module 2: CLI, Bindings & Config Compilers** | `crates/v2ray-conf` | `jsonc` (10-state line-preserving stripper), `merge` (3-phase AST merge), `geodata` (`standard` + 8KB zero-alloc `0x0A` `memconservative`), `v4` & `v5` (`prost-reflect` + `50000` extensions + Restricted Mode) |
| | `crates/v2ray-distro` | Dead-strip-proof Cargo-feature-driven component registration table |
| | `crates/v2ray-cli` | `v2ray` CLI daemon (`run`, `test`, `convert`, `version`, `api`, `tls`, `uuid`, `x25519`, `engineering tlsmirror-enrollment-link`) |
| | `crates/v2ray-binding` | Sandboxed host/mobile binding (`rlib`, `#![forbid(unsafe_code)]`) without `os.Chdir` pollution |
| **Module 3: Traffic Dispatch & Proxy Management** | `crates/v2ray-app-proxyman` | `inbound` (static TCP/UDP workers, ABA-safe `UdpWorker`, $O(1)$ RAII dynamic port rotation), `outbound` (DAG Mode A/B proxy chains, `Mux`, `PacketAddr`) |
| | `crates/v2ray-app-dispatcher` | `DefaultDispatcher`, zero-loss `CachedReader`, `sniffer` (HTTP, TLS, zero-alloc RFC 9001 QUIC Initial, BitTorrent/uTP, FakeDNS composite), `stats` |
| **Module 4: Smart Routing & DNS Engine** | `crates/v2ray-app-router` | Sync/async hybrid `Router`, shared `IpRangeSet` `geoip`, `starlark_attr`, `balancer` (`random`, `leastPing`, `leastLoad`) |
| | `crates/v2ray-app-dns` | Singleflight `cache`, `hosts`, `transport` (UDP/TCP/DoH/DoQ + RFC 7871 EDNS0), `u128` `SlabBiLru` `fakedns` |
| **Module 5: Proxy Protocol Codecs** | `crates/v2ray-proxy` | `vmess` (`VmessNestedHmac`, `Shake128`, AEAD), `vless`, `trojan`, `shadowsocks`, `shadowsocks2022`, `wireguard`, `hysteria2`, `vlite` (official 7-layer wire stack), `dokodemo`, `freedom`, `dns`, `socks`, `http`, `loopback`, `blackhole`, `fallback`, `drainer` |
| **Module 6: Transports & Network Security** | `crates/v2ray-transport` | `internet`, `sockopt` (MPTCP, TFO, TPROXY), `tagged`, `headers`, `tcp`, `udp`, `uds` (108B abstract padding), `ws` (0-RTT), `httpupgrade` (0-RTT), `grpc` (Gun), `h2`, custom big-endian `mkcp`, `quic`, `dtls` (`pion/dtls/v3` 6-Flight PSK), `request`, `rrpit` (`smux` v1/v2 + RaptorQ), `tls` (chain pinning/dynamic CA/ECH), `utls` (wire-exact `ClientHello` via `patches/rustls`), `tlsmirror` (`mirrorenrollment` + RoundTripper) |
| **Module 7: Common Runtime & Extension Services** | `crates/v2ray-common` | 4-tier RAII `IoBuffer` pool, 3-state cooperative `Pipe`, zero-lock `ActivityTimer`, `mux` (`v1.mux.cool:9527`), `packetaddr`, `strmatcher` (`ahash` CHD MPH + AC automaton), `antireplay`, `dual_stack`, `packetswitch`, `stun` |
| | `crates/v2ray-app-services` | `policy`, `stats`, `log`, `storage`, `reverse`, `tun` (`etherparse` + `smoltcp` pre-poll SYN hook), `observatory`, `subscription` (`.jsont` Go-template engine), `commander` & `webcommander`, `restfulapi`, `instman`, `browserforwarder`, `webrtc` (`Port Blossom`) |

## Build & Verification

```bash
# Run full workspace unit tests (284 tests, 0 warnings)
cargo test --workspace

# Build release binary
cargo build --release --bin v2ray

# Verify zero C/C++ crypto dependencies (must print nothing)
cargo tree --edges normal | rg '(\bring\b|aws-lc|openssl|boring)'

# Run v2ray CLI
./target/release/v2ray version
./target/release/v2ray run -c config.json
```
