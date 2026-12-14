#![forbid(unsafe_code)]
//! Happy Eyeballs v2 `RacingDialer` (RFC 8305) and dual-stack IPv4/IPv6 `FusedPacketConn`.

use crate::buf::{IoBuffer, BUF_SIZE};
use crate::error::{V2Error, V2Result};
use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

/// RFC 8305 Section 5 default Connection Attempt Delay (250 ms).
pub const DEFAULT_CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Interleaves candidate IPs by address family (`[preferred_0, fallback_0, preferred_1, fallback_1, ...]`)
/// per RFC 8305 Section 4 while preserving intra-family DNS order and deduplicating exact duplicates.
pub fn interleave_addrs(ips: &[IpAddr], prefer_ipv6: bool) -> Vec<IpAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for &ip in ips {
        match ip {
            IpAddr::V6(_) => {
                if !v6.contains(&ip) {
                    v6.push(ip);
                }
            }
            IpAddr::V4(_) => {
                if !v4.contains(&ip) {
                    v4.push(ip);
                }
            }
        }
    }

    let (primary, secondary) = if prefer_ipv6 {
        (v6, v4)
    } else {
        (v4, v6)
    };

    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    let mut i_p = primary.into_iter();
    let mut i_s = secondary.into_iter();
    loop {
        match (i_p.next(), i_s.next()) {
            (Some(p), Some(s)) => {
                out.push(p);
                out.push(s);
            }
            (Some(p), None) => {
                out.push(p);
                out.extend(i_p);
                break;
            }
            (None, Some(s)) => {
                out.push(s);
                out.extend(i_s);
                break;
            }
            (None, None) => break,
        }
    }
    out
}

/// Happy Eyeballs v2 (RFC 8305) staggered racing dialer (`common/dualStack/happyEyeball/racingDialer.go`).
///
/// - Interleaves IPv6 and IPv4 addresses according to `prefer_ipv6`.
/// - Staggers consecutive connection attempts by `attempt_delay` (default `250ms`).
/// - Immediately launches the next candidate with zero wait if an active attempt fails early.
/// - Cancels and drops all losing in-flight attempts the instant the first connection succeeds.
#[derive(Debug, Clone, Copy)]
pub struct RacingDialer {
    pub prefer_ipv6: bool,
    pub attempt_delay: Duration,
}

impl Default for RacingDialer {
    fn default() -> Self {
        Self {
            prefer_ipv6: true,
            attempt_delay: DEFAULT_CONNECTION_ATTEMPT_DELAY,
        }
    }
}

impl RacingDialer {
    #[inline]
    pub const fn new(prefer_ipv6: bool, attempt_delay: Duration) -> Self {
        Self {
            prefer_ipv6,
            attempt_delay,
        }
    }

    pub async fn dial<C, F, Fut>(&self, ips: &[IpAddr], dial_fn: F) -> V2Result<(C, IpAddr)>
    where
        F: FnMut(IpAddr) -> Fut,
        Fut: Future<Output = V2Result<C>>,
    {
        self.dial_with_cancel(ips, None, dial_fn).await
    }

    pub async fn dial_with_cancel<C, F, Fut>(
        &self,
        ips: &[IpAddr],
        cancel: Option<&CancellationToken>,
        mut dial_fn: F,
    ) -> V2Result<(C, IpAddr)>
    where
        F: FnMut(IpAddr) -> Fut,
        Fut: Future<Output = V2Result<C>>,
    {
        let ordered = interleave_addrs(ips, self.prefer_ipv6);
        if ordered.is_empty() {
            return Err(V2Error::NotFound("no addresses to dial".into()));
        }

        async fn wrap_attempt<C, Fut: Future<Output = V2Result<C>>>(
            ip: IpAddr,
            fut: Fut,
        ) -> (IpAddr, V2Result<C>) {
            (ip, fut.await)
        }

        let mut in_flight = FuturesUnordered::new();
        let mut next_idx = 0usize;
        let mut first_err: Option<V2Error> = None;

        // Launch the first candidate immediately.
        let first_ip = ordered[next_idx];
        next_idx += 1;
        in_flight.push(wrap_attempt(first_ip, dial_fn(first_ip)));

        let delay = self.attempt_delay;
        let stagger = tokio::time::sleep(delay);
        tokio::pin!(stagger);

        while !in_flight.is_empty() || next_idx < ordered.len() {
            let has_more = next_idx < ordered.len();

            tokio::select! {
                biased;
                () = async {
                    match cancel {
                        Some(tok) => tok.cancelled().await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    return Err(V2Error::Canceled);
                }

                Some((ip, res)) = in_flight.next(), if !in_flight.is_empty() => {
                    match res {
                        Ok(conn) => {
                            // Dropping `in_flight` cancels all remaining dial futures cleanly.
                            return Ok((conn, ip));
                        }
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                            // RFC 8305 fast failover: launch next candidate immediately on failure!
                            if next_idx < ordered.len() {
                                let nip = ordered[next_idx];
                                next_idx += 1;
                                in_flight.push(wrap_attempt(nip, dial_fn(nip)));
                                stagger.as_mut().reset(tokio::time::Instant::now() + delay);
                            }
                        }
                    }
                }

                () = &mut stagger, if has_more => {
                    let nip = ordered[next_idx];
                    next_idx += 1;
                    in_flight.push(wrap_attempt(nip, dial_fn(nip)));
                    if next_idx < ordered.len() {
                        stagger.as_mut().reset(tokio::time::Instant::now() + delay);
                    }
                }
            }
        }

        Err(first_err.unwrap_or_else(|| V2Error::other("all dial attempts failed")))
    }

    /// Races TCP connection attempts across `ips` to `port` using Happy Eyeballs v2.
    pub async fn dial_tcp(
        &self,
        ips: &[IpAddr],
        port: u16,
        cancel: Option<&CancellationToken>,
    ) -> V2Result<(TcpStream, SocketAddr)> {
        let (stream, ip) = self
            .dial_with_cancel(ips, cancel, |ip| async move {
                let sa = SocketAddr::new(ip, port);
                let s = TcpStream::connect(sa).await?;
                Ok(s)
            })
            .await?;
        Ok((stream, SocketAddr::new(ip, port)))
    }
}

/// Functional shorthand for Happy Eyeballs v2 racing dial.
pub async fn race_dial<C, F, Fut>(
    ips: &[IpAddr],
    prefer_ipv6: bool,
    attempt_delay: Duration,
    dial_fn: F,
) -> V2Result<(C, IpAddr)>
where
    F: FnMut(IpAddr) -> Fut,
    Fut: Future<Output = V2Result<C>>,
{
    RacingDialer::new(prefer_ipv6, attempt_delay)
        .dial(ips, dial_fn)
        .await
}

// ============================================================================
// Dual-Stack `FusedPacketConn` (`common/dualStack/fusedPacketConn`)
// ============================================================================

/// Abstract async UDP datagram socket trait implemented for `tokio::net::UdpSocket` and `Arc<UdpSocket>`.
#[async_trait]
pub trait AsyncPacketSocket: Send + Sync + 'static {
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    fn local_addr(&self) -> io::Result<SocketAddr>;
}

#[async_trait]
impl AsyncPacketSocket for UdpSocket {
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        UdpSocket::send_to(self, buf, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buf).await
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        UdpSocket::local_addr(self)
    }
}

#[async_trait]
impl<T: AsyncPacketSocket> AsyncPacketSocket for Arc<T> {
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        (**self).send_to(buf, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        (**self).recv_from(buf).await
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        (**self).local_addr()
    }
}

/// Fuses an IPv4 packet socket and an IPv6 packet socket into a unified dual-stack UDP socket
/// (`common/dualStack/fusedPacketConn/fusedPacketSocket.go`).
pub struct FusedPacketConn<S: AsyncPacketSocket = Arc<UdpSocket>> {
    ipv4: S,
    ipv6: S,
    local_addr_prefer_ipv6: bool,
    closed: AtomicBool,
    cancel: CancellationToken,
}

impl FusedPacketConn<Arc<UdpSocket>> {
    pub async fn bind_dual_stack(
        v4_bind: SocketAddr,
        v6_bind: SocketAddr,
        local_addr_prefer_ipv6: bool,
    ) -> V2Result<Self> {
        let s4 = Arc::new(UdpSocket::bind(v4_bind).await?);
        let s6 = Arc::new(UdpSocket::bind(v6_bind).await?);
        Ok(Self::new(s4, s6, local_addr_prefer_ipv6))
    }
}

impl<S: AsyncPacketSocket> FusedPacketConn<S> {
    pub fn new(ipv4: S, ipv6: S, local_addr_prefer_ipv6: bool) -> Self {
        Self {
            ipv4,
            ipv6,
            local_addr_prefer_ipv6,
            closed: AtomicBool::new(false),
            cancel: CancellationToken::new(),
        }
    }

    #[inline]
    pub fn ipv4_socket(&self) -> &S {
        &self.ipv4
    }

    #[inline]
    pub fn ipv6_socket(&self) -> &S {
        &self.ipv6
    }

    pub fn local_addr(&self) -> V2Result<SocketAddr> {
        if self.local_addr_prefer_ipv6 {
            Ok(self.ipv6.local_addr()?)
        } else {
            Ok(self.ipv4.local_addr()?)
        }
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> V2Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(V2Error::PipeClosed);
        }
        match target {
            SocketAddr::V4(_) => Ok(self.ipv4.send_to(payload, target).await?),
            SocketAddr::V6(_) => Ok(self.ipv6.send_to(payload, target).await?),
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, SocketAddr)> {
        if self.closed.load(Ordering::Acquire) {
            return Err(V2Error::PipeClosed);
        }
        let cap = buf.len().max(BUF_SIZE);
        let mut b4 = IoBuffer::with_capacity(cap);
        let mut b6 = IoBuffer::with_capacity(cap);
        let s4 = b4.extend(buf.len());
        let s6 = b6.extend(buf.len());

        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(V2Error::PipeClosed),
            res4 = self.ipv4.recv_from(s4) => {
                let (n, addr) = res4?;
                let take = n.min(buf.len());
                buf[..take].copy_from_slice(&s4[..take]);
                Ok((take, addr))
            }
            res6 = self.ipv6.recv_from(s6) => {
                let (n, addr) = res6?;
                let take = n.min(buf.len());
                buf[..take].copy_from_slice(&s6[..take]);
                Ok((take, addr))
            }
        }
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.cancel.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn interleave_addrs_alternates_v6_and_v4() {
        let v4_1: IpAddr = "1.1.1.1".parse().unwrap();
        let v4_2: IpAddr = "1.0.0.1".parse().unwrap();
        let v6_1: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let v6_2: IpAddr = "2606:4700:4700::1001".parse().unwrap();
        let v6_3: IpAddr = "2606:4700:4700::64".parse().unwrap();

        let input = [v4_1, v4_2, v6_1, v6_2, v6_3];
        assert_eq!(
            interleave_addrs(&input, true),
            vec![v6_1, v4_1, v6_2, v4_2, v6_3]
        );
        assert_eq!(
            interleave_addrs(&input, false),
            vec![v4_1, v6_1, v4_2, v6_2, v6_3]
        );
    }

    #[tokio::test]
    async fn racing_dialer_staggers_and_wins_with_fast_fallback() {
        let slow_v6: IpAddr = "2001:db8::1".parse().unwrap();
        let fast_v4: IpAddr = "192.0.2.1".parse().unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let att_clone = Arc::clone(&attempts);

        let dialer = RacingDialer::new(true, Duration::from_millis(40));
        let start = tokio::time::Instant::now();
        let (label, winner_ip) = dialer
            .dial(&[fast_v4, slow_v6], move |ip| {
                let att = Arc::clone(&att_clone);
                async move {
                    att.fetch_add(1, Ordering::SeqCst);
                    if ip.is_ipv6() {
                        // Simulate blackholed IPv6 path (5s hang)
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Ok("v6")
                    } else {
                        // IPv4 connects in 5ms once launched after 40ms stagger
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        Ok("v4")
                    }
                }
            })
            .await
            .unwrap();

        let elapsed = start.elapsed();
        assert_eq!(label, "v4");
        assert_eq!(winner_ip, fast_v4);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(
            elapsed >= Duration::from_millis(35) && elapsed < Duration::from_secs(1),
            "expected ~45ms Happy Eyeballs fallback, got {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn racing_dialer_immediate_failover_without_waiting_250ms() {
        let broken_v6: IpAddr = "2001:db8::dead".parse().unwrap();
        let working_v4: IpAddr = "192.0.2.2".parse().unwrap();

        // Set a huge 5s attempt_delay: since broken_v6 fails immediately,
        // RFC 8305 fast failover must launch working_v4 right away without waiting 5s!
        let dialer = RacingDialer::new(true, Duration::from_secs(5));
        let start = tokio::time::Instant::now();
        let (_, winner) = dialer
            .dial(&[working_v4, broken_v6], |ip| async move {
                if ip.is_ipv6() {
                    Err(V2Error::other("ENETUNREACH"))
                } else {
                    Ok(())
                }
            })
            .await
            .unwrap();

        assert_eq!(winner, working_v4);
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[tokio::test]
    async fn fused_packet_conn_routes_ipv4_and_ipv6_datagrams() {
        let peer_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_v4_addr = peer_v4.local_addr().unwrap();

        let fused_v4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let fused_v4_addr = fused_v4.local_addr().unwrap();

        // Bind IPv6 loopback if enabled on this VM, else use a second v4 socket via custom mock or check ::1
        if let Ok(s6) = UdpSocket::bind("[::1]:0").await {
            let fused_v6 = Arc::new(s6);
            let fused_v6_addr = fused_v6.local_addr().unwrap();
            let peer_v6 = UdpSocket::bind("[::1]:0").await.unwrap();
            let peer_v6_addr = peer_v6.local_addr().unwrap();

            let fused = FusedPacketConn::new(fused_v4, fused_v6, true);
            assert_eq!(fused.local_addr().unwrap(), fused_v6_addr);

            // Send IPv4 & IPv6 outbound through fused socket
            fused.send_to(b"hello-v4", peer_v4_addr).await.unwrap();
            fused.send_to(b"hello-v6", peer_v6_addr).await.unwrap();

            let mut tmp = [0u8; 64];
            let (n4, from4) = peer_v4.recv_from(&mut tmp).await.unwrap();
            assert_eq!(&tmp[..n4], b"hello-v4");
            assert_eq!(from4, fused_v4_addr);

            let (n6, from6) = peer_v6.recv_from(&mut tmp).await.unwrap();
            assert_eq!(&tmp[..n6], b"hello-v6");
            assert_eq!(from6, fused_v6_addr);

            // Receive inbound IPv6 & IPv4 datagrams through fused socket
            peer_v6.send_to(b"reply-v6", fused_v6_addr).await.unwrap();
            let (rn6, rfrom6) = fused.recv_from(&mut tmp).await.unwrap();
            assert_eq!(&tmp[..rn6], b"reply-v6");
            assert_eq!(rfrom6, peer_v6_addr);

            peer_v4.send_to(b"reply-v4", fused_v4_addr).await.unwrap();
            let (rn4, rfrom4) = fused.recv_from(&mut tmp).await.unwrap();
            assert_eq!(&tmp[..rn4], b"reply-v4");
            assert_eq!(rfrom4, peer_v4_addr);

            fused.close();
            assert!(fused.recv_from(&mut tmp).await.is_err());
        } else {
            // IPv6 disabled in kernel fallback test
            let alt_v4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let fused = FusedPacketConn::new(fused_v4, alt_v4, false);
            fused.send_to(b"hello-v4", peer_v4_addr).await.unwrap();
            let mut tmp = [0u8; 64];
            let (n4, _) = peer_v4.recv_from(&mut tmp).await.unwrap();
            assert_eq!(&tmp[..n4], b"hello-v4");
            fused.close();
        }
    }
}
