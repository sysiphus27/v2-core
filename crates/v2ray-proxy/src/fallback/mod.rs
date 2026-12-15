//! 2D `[alpn][path]` fallback router and HAProxy PROXY Protocol v1/v2 injector
//! shared by `vless` and `trojan` inbounds.

use crate::common::PeekableStream;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use v2ray_common::{ActivityTimer, ConnectionMeta, SessionContext, V2Error, V2Result};
use v2ray_core::SessionPolicy;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackRule {
    pub alpn: String,
    pub path: String,
    pub dest_type: String,
    pub dest: String,
    pub xver: u64,
}

/// 2D `[alpn][path]` fallback router matching Go `vless/inbound/inbound.go` and `trojan/server.go`.
#[derive(Debug, Clone)]
pub struct FallbackRouter {
    table: HashMap<String, HashMap<String, FallbackRule>>,
}

impl FallbackRouter {
    pub fn new(rules: Vec<FallbackRule>) -> Option<Self> {
        if rules.is_empty() {
            return None;
        }
        let mut table: HashMap<String, HashMap<String, FallbackRule>> = HashMap::new();
        for fb in rules {
            table
                .entry(fb.alpn.clone())
                .or_default()
                .insert(fb.path.clone(), fb);
        }
        // Inherit default `alpn == ""` path rules into specific ALPN maps when absent (`inbound.go:112-122`).
        if let Some(default_paths) = table.get("").cloned() {
            for (alpn, pfb) in table.iter_mut() {
                if !alpn.is_empty() {
                    for (path, fb) in &default_paths {
                        pfb.entry(path.clone()).or_insert_with(|| fb.clone());
                    }
                }
            }
        }
        Some(Self { table })
    }

    /// Match a fallback rule using `meta.negotiated_alpn` and non-destructively peeked `initial_bytes`.
    pub fn select(
        &self,
        negotiated_alpn: Option<&str>,
        initial_bytes: &[u8],
    ) -> V2Result<&FallbackRule> {
        let mut alpn = "";
        if self.table.len() > 1 || !self.table.contains_key("") {
            let real_alpn = negotiated_alpn.unwrap_or("");
            if self.table.contains_key(real_alpn) {
                alpn = real_alpn;
            }
        }
        let pfb = self
            .table
            .get(alpn)
            .ok_or_else(|| V2Error::protocol("failed to find default `alpn` fallback config"))?;

        let mut matched_key = "";
        if pfb.len() > 1 || !pfb.contains_key("") {
            if let Some(http_path) = extract_http_request_path(initial_bytes) {
                if let Some((k, _)) = pfb.get_key_value(http_path) {
                    matched_key = k.as_str();
                }
            }
        }

        pfb.get(matched_key)
            .ok_or_else(|| V2Error::protocol("failed to find default `path` fallback config"))
    }

    /// Dial the matched fallback backend, optionally inject PROXY Protocol v1/v2 (`xver = 1` or `2`),
    /// replay `peeked` initial bytes without loss, and relay bidirectionally until completion.
    pub async fn execute<S>(
        &self,
        ctx: &SessionContext,
        peeked: Vec<u8>,
        client_conn: S,
        meta: &ConnectionMeta,
        policy: SessionPolicy,
    ) -> V2Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let rule = self.select(meta.negotiated_alpn.as_deref(), &peeked)?;
        let proxy_hdr = if rule.xver == 1 || rule.xver == 2 {
            let remote = meta
                .remote_addr
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
            let local = meta
                .local_addr
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
            Some(encode_proxy_protocol_header(rule.xver, remote, local))
        } else {
            None
        };

        let replay_client = PeekableStream::new(peeked, client_conn);
        if is_unix_fallback(&rule.dest_type, &rule.dest) {
            #[cfg(unix)]
            {
                let path = rule.dest.strip_prefix('@').map_or_else(
                    || rule.dest.clone(),
                    |abstract_name| format!("\0{abstract_name}"),
                );
                let mut backend = tokio::net::UnixStream::connect(&path).await?;
                if let Some(hdr) = proxy_hdr {
                    backend.write_all(&hdr).await?;
                }
                return relay_two_streams(ctx, replay_client, backend, policy).await;
            }
            #[cfg(not(unix))]
            {
                return Err(V2Error::Unsupported(
                    "unix domain socket fallback requires unix target".into(),
                ));
            }
        }

        let target_addr = normalize_tcp_fallback_dest(&rule.dest);
        let mut backend = TcpStream::connect(&target_addr).await?;
        let _ = backend.set_nodelay(true);
        if let Some(hdr) = proxy_hdr {
            backend.write_all(&hdr).await?;
        }
        relay_two_streams(ctx, replay_client, backend, policy).await
    }
}

/// Extract HTTP/1.x request path from the first `<= 64` peeked bytes, skipping `PRI * HTTP/2.0` (`h2c`).
pub fn extract_http_request_path(first_bytes: &[u8]) -> Option<&str> {
    if first_bytes.len() < 14 {
        return None;
    }
    if first_bytes.len() > 4 && first_bytes[4] == b'*' {
        return None; // `PRI * HTTP/2.0`
    }
    let max_method_end = 8.min(first_bytes.len().saturating_sub(1));
    for i in 4..=max_method_end {
        if first_bytes[i] == b'/' && first_bytes[i - 1] == b' ' {
            let search_limit = first_bytes.len().min(64);
            for (j, &b) in first_bytes
                .iter()
                .enumerate()
                .take(search_limit)
                .skip(i + 1)
            {
                if b == b'\r' || b == b'\n' {
                    return None;
                }
                if b == b' ' {
                    return std::str::from_utf8(&first_bytes[i..j]).ok();
                }
            }
            break;
        }
    }
    None
}

fn is_unix_fallback(dest_type: &str, dest: &str) -> bool {
    dest_type.eq_ignore_ascii_case("unix") || dest.starts_with('/') || dest.starts_with('@')
}

fn normalize_tcp_fallback_dest(dest: &str) -> String {
    let trimmed = dest.trim();
    if trimmed.parse::<u16>().is_ok() {
        format!("127.0.0.1:{trimmed}")
    } else if trimmed.starts_with(':') {
        format!("127.0.0.1{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

/// Encode HAProxy PROXY Protocol v1 (text) or v2 (binary) header (`inbound.go:298-320`).
pub fn encode_proxy_protocol_header(xver: u64, remote: SocketAddr, local: SocketAddr) -> Vec<u8> {
    match xver {
        1 => match (remote.ip(), local.ip()) {
            (IpAddr::V4(rip), IpAddr::V4(lip)) => format!(
                "PROXY TCP4 {} {} {} {}\r\n",
                rip,
                lip,
                remote.port(),
                local.port()
            )
            .into_bytes(),
            (rip, lip) => {
                let r6 = match rip {
                    IpAddr::V6(v6) => v6,
                    IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                };
                let l6 = match lip {
                    IpAddr::V6(v6) => v6,
                    IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                };
                format!(
                    "PROXY TCP6 {} {} {} {}\r\n",
                    r6,
                    l6,
                    remote.port(),
                    local.port()
                )
                .into_bytes()
            }
        },
        2 => {
            let mut out = Vec::with_capacity(52);
            // 12-byte PROXY v2 signature + 0x21 (version 2 | PROXY command)
            out.extend_from_slice(b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A\x21");
            match (remote.ip(), local.ip()) {
                (IpAddr::V4(rip), IpAddr::V4(lip)) => {
                    out.extend_from_slice(b"\x11\x00\x0C"); // AF_INET | STREAM, length 12
                    out.extend_from_slice(&rip.octets());
                    out.extend_from_slice(&lip.octets());
                }
                (rip, lip) => {
                    let r6 = match rip {
                        IpAddr::V6(v6) => v6,
                        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                    };
                    let l6 = match lip {
                        IpAddr::V6(v6) => v6,
                        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                    };
                    out.extend_from_slice(b"\x21\x00\x24"); // AF_INET6 | STREAM, length 36
                    out.extend_from_slice(&r6.octets());
                    out.extend_from_slice(&l6.octets());
                }
            }
            out.extend_from_slice(&remote.port().to_be_bytes());
            out.extend_from_slice(&local.port().to_be_bytes());
            out
        }
        _ => Vec::new(),
    }
}

async fn relay_two_streams<A, B>(
    ctx: &SessionContext,
    a: A,
    b: B,
    policy: SessionPolicy,
) -> V2Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let cancel = CancellationToken::new();
    let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
    let half_closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let t1 = timer.clone();
    let hc1 = std::sync::Arc::clone(&half_closed);
    let c2s = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let n = tokio::io::AsyncReadExt::read(&mut ar, &mut buf).await?;
            if n == 0 {
                let _ = bw.shutdown().await;
                hc1.store(true, std::sync::atomic::Ordering::Release);
                t1.set_timeout(policy.timeouts.downlink_only);
                return Ok::<(), std::io::Error>(());
            }
            t1.update();
            bw.write_all(&buf[..n]).await?;
            bw.flush().await?;
        }
    };

    let t2 = timer.clone();
    let hc2 = std::sync::Arc::clone(&half_closed);
    let s2c = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let n = tokio::io::AsyncReadExt::read(&mut br, &mut buf).await?;
            if n == 0 {
                let _ = aw.flush().await;
                hc2.store(true, std::sync::atomic::Ordering::Release);
                t2.set_timeout(policy.timeouts.uplink_only);
                return Ok::<(), std::io::Error>(());
            }
            t2.update();
            aw.write_all(&buf[..n]).await?;
            aw.flush().await?;
        }
    };

    let res = tokio::select! {
        () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
        () = cancel.cancelled() => {
            if half_closed.load(std::sync::atomic::Ordering::Acquire) {
                Ok(())
            } else {
                Err(V2Error::Timeout)
            }
        }
        r = async { tokio::try_join!(c2s, s2c) } => r.map(|_| ()).map_err(V2Error::Io),
    };
    timer.cancel();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_2d_alpn_and_path_prefix_matching() {
        let router = FallbackRouter::new(vec![
            FallbackRule {
                alpn: String::new(),
                path: String::new(),
                dest_type: "tcp".into(),
                dest: "8080".into(),
                xver: 0,
            },
            FallbackRule {
                alpn: String::new(),
                path: "/ws".into(),
                dest_type: "tcp".into(),
                dest: "8081".into(),
                xver: 1,
            },
            FallbackRule {
                alpn: "h2".into(),
                path: String::new(),
                dest_type: "tcp".into(),
                dest: "8082".into(),
                xver: 2,
            },
        ])
        .unwrap();

        // H2 negotiated ALPN matches `h2` default rule.
        let r_h2 = router
            .select(Some("h2"), b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .unwrap();
        assert_eq!(r_h2.dest, "8082");

        // `h2` inherits `""`'s `/ws` path rule on EXACT path match (`/ws`)!
        let r_h2_ws = router
            .select(Some("h2"), b"GET /ws HTTP/1.1\r\nHost: example.com\r\n")
            .unwrap();
        assert_eq!(r_h2_ws.dest, "8081");

        // Non-exact prefix (`/ws/room1`) must NOT match `/ws`, falling back to `h2` default (`8082`)!
        let r_h2_prefix = router
            .select(Some("h2"), b"GET /ws/room1 HTTP/1.1\r\nHost: example.com\r\n")
            .unwrap();
        assert_eq!(r_h2_prefix.dest, "8082");

        // HTTP/1.1 unknown path falls back to `""`/`""`.
        let r_def = router
            .select(
                Some("http/1.1"),
                b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n",
            )
            .unwrap();
        assert_eq!(r_def.dest, "8080");
    }

    #[test]
    fn proxy_protocol_v1_and_v2_wire_encoding() {
        let src: SocketAddr = "192.0.2.10:54321".parse().unwrap();
        let dst: SocketAddr = "198.51.100.20:443".parse().unwrap();

        let v1 = encode_proxy_protocol_header(1, src, dst);
        assert_eq!(
            v1,
            b"PROXY TCP4 192.0.2.10 198.51.100.20 54321 443\r\n"
        );

        let v2 = encode_proxy_protocol_header(2, src, dst);
        assert_eq!(v2.len(), 28);
        assert_eq!(
            &v2[..16],
            b"\x0D\x0A\x0D\x0A\x00\x0D\x0A\x51\x55\x49\x54\x0A\x21\x11\x00\x0C"
        );
        assert_eq!(&v2[16..20], &[192, 0, 2, 10]);
        assert_eq!(&v2[20..24], &[198, 51, 100, 20]);
        assert_eq!(u16::from_be_bytes([v2[24], v2[25]]), 54321);
        assert_eq!(u16::from_be_bytes([v2[26], v2[27]]), 443);
    }
}
