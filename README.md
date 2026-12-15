# v2-core

基于纯 Rust 实现的 [`v2fly/v2ray-core`](https://github.com/v2fly/v2ray-core)（v5.57.2）核心，兼容 V4 / V5 配置格式，支持主流代理协议与传输层、智能路由 / DNS、以及 Linux TUN / macOS `utun`。

---

## 安装

### 方式一：一键脚本安装（推荐）

配套工具集见 [`sysiphus27/v2-tool`](https://github.com/sysiphus27/v2-tool)：

- **Linux 服务端（自动安装并加入 systemd 开机自启动）**
  ```bash
  bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/server/install_server.sh)
  ```

- **macOS / Linux 客户端（`v2-tui`，首次启动自动下载 `v2-core`）**
  ```bash
  bash <(curl -fsSL https://raw.githubusercontent.com/sysiphus27/v2-tool/main/client/install_tui.sh)
  ~/.v2/bin/v2-tui
  ```

### 方式二：直接下载预编译二进制

前往 [Releases](https://github.com/sysiphus27/v2-core/releases) 下载对应平台文件并校验 `SHA256SUMS`：

| 平台 | 文件名 |
| :--- | :--- |
| Linux x86_64 (glibc ≥ 2.34) | `v2ray-linux-amd64` |
| Linux x86_64 (静态 musl) | `v2ray-linux-amd64-musl` |
| Linux ARM64 | `v2ray-linux-arm64` |
| Linux ARMv7 | `v2ray-linux-armv7` |
| Linux x86 (32-bit) | `v2ray-linux-386` |
| macOS Apple Silicon | `v2ray-darwin-arm64` |
| macOS Intel | `v2ray-darwin-amd64` |

以 Linux x86_64 为例：

```bash
curl -fsSLO https://github.com/sysiphus27/v2-core/releases/latest/download/v2ray-linux-amd64
curl -fsSLO https://github.com/sysiphus27/v2-core/releases/latest/download/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
chmod +x v2ray-linux-amd64
sudo mv v2ray-linux-amd64 /usr/local/bin/v2ray
```

### 方式三：从源码编译

需要 Rust 工具链（`cargo`）：

```bash
git clone https://github.com/sysiphus27/v2-core.git
cd v2-core
cargo build --release --bin v2ray
./target/release/v2ray version
```

---

## 基本使用

```bash
# 查看版本
v2ray version

# 校验配置文件
v2ray test -c config.json

# 启动服务
v2ray run -c config.json
```

常用子命令：`run`、`test`、`convert`、`version`、`uuid`、`x25519`、`tls`、`api`。
