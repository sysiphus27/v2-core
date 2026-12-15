use crate::{internet, sockopt, tagged};
use async_trait::async_trait;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use v2ray_common::{ConnectionMeta, Destination, Network, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedPacketConn, BoxedTransportListener, BoxedTransportStream, InstanceHandle,
    OnInboundConnection, OnInboundDatagram, PacketConn, TransportEnv, TransportPlugin,
};
use v2ray_proto::v2ray::core::transport::internet::StreamConfig;

pub struct UdpTransport;

/// OS `UdpSocket` wrapper implementing `v2ray_core::PacketConn`.
pub struct OsUdpPacketConn {
    socket: Arc<UdpSocket>,
    instance: InstanceHandle,
    skip_dns_resolve: bool,
}

impl OsUdpPacketConn {
    pub fn new(socket: Arc<UdpSocket>, instance: InstanceHandle) -> Self {
        Self {
            socket,
            instance,
            skip_dns_resolve: false,
        }
    }

    pub fn with_skip_dns_resolve(
        socket: Arc<UdpSocket>,
        instance: InstanceHandle,
        skip_dns_resolve: bool,
    ) -> Self {
        Self {
            socket,
            instance,
            skip_dns_resolve,
        }
    }
}

#[async_trait]
impl PacketConn for OsUdpPacketConn {
    async fn send_to(&self, payload: &[u8], dest: &Destination) -> V2Result<usize> {
        let target = if let Some(sa) = dest.to_socket_addr() {
            sa
        } else {
            let mut ctx = SessionContext::new();
            ctx.content.skip_dns_resolve = self.skip_dns_resolve;
            let resolved =
                sockopt::resolve_destination_addrs_with_ctx(&ctx, dest, &self.instance).await?;
            *resolved
                .first()
                .ok_or_else(|| V2Error::NotFound(format!("unable to resolve `{dest}`")))?
        };
        Ok(self.socket.send_to(payload, target).await?)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)> {
        let (n, src) = self.socket.recv_from(buf).await?;
        Ok((n, Destination::from_socket_addr(Network::Udp, src)))
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr().ok()
    }
}

/// Stream-over-UDP adapter (`AsyncRead + AsyncWrite`) over a connected `UdpSocket`,
/// enabling stream-based outbound proxies (`Freedom`, `DNS`, etc.) to dial `Network::Udp` seamlessly.
pub struct ConnectedUdpStream {
    socket: Arc<UdpSocket>,
}

impl ConnectedUdpStream {
    pub fn new(socket: Arc<UdpSocket>) -> Self {
        Self { socket }
    }
}

impl AsyncRead for ConnectedUdpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.socket.poll_recv(cx, buf)
    }
}

impl AsyncWrite for ConnectedUdpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.socket.poll_send(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[async_trait]
impl TransportPlugin for UdpTransport {
    fn protocol_name(&self) -> &'static str {
        "udp"
    }

    fn handles_own_security(&self) -> bool {
        true
    }

    async fn dial_stream(
        &self,
        ctx: &SessionContext,
        dest: Destination,
        stream_config: Option<&StreamConfig>,
        _env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let udp_dest = Destination::new(Network::Udp, dest.address.clone(), dest.port);
        if let Some(tag) = tagged::get_transport_layer_proxy_tag(ctx) {
            return tagged::dial_tagged_outbound(ctx, udp_dest, tag, instance).await;
        }

        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let resolved =
            sockopt::resolve_destination_addrs_with_ctx(ctx, &udp_dest, instance).await?;
        let target = *resolved
            .first()
            .ok_or_else(|| V2Error::NotFound(format!("unable to resolve `{udp_dest}`")))?;

        let local_bind = if target.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let udp = sockopt::bind_udp_with_sockopt(local_bind, false, sock_cfg, ctx.sockopt.mark)?;
        udp.connect(target).await?;

        let meta = ConnectionMeta {
            local_addr: udp.local_addr().ok(),
            remote_addr: Some(target),
            ..Default::default()
        };
        Ok((Box::new(ConnectedUdpStream::new(Arc::new(udp))), meta))
    }

    async fn listen_stream(
        &self,
        _bind_addr: Destination,
        _stream_config: Option<&StreamConfig>,
        _env: &TransportEnv,
        _instance: &InstanceHandle,
        _on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        Err(V2Error::Unsupported(
            "use `listen_datagram` for inbound UDP sockets".into(),
        ))
    }

    async fn dial_datagram(
        &self,
        ctx: &SessionContext,
        bind_local: Option<SocketAddr>,
        stream_config: Option<&StreamConfig>,
        _env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<BoxedPacketConn> {
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let bind_sa = bind_local
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let udp = sockopt::bind_udp_with_sockopt(bind_sa, false, sock_cfg, ctx.sockopt.mark)?;
        Ok(Box::new(OsUdpPacketConn::with_skip_dns_resolve(
            Arc::new(udp),
            instance.clone(),
            ctx.content.skip_dns_resolve,
        )))
    }

    async fn listen_datagram(
        &self,
        bind_addr: SocketAddr,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
        on_packet: OnInboundDatagram,
    ) -> V2Result<(BoxedTransportListener, Arc<dyn PacketConn>)> {
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let want_orig_dst = sock_cfg.is_some_and(|c| c.receive_original_dest_address);
        let udp = Arc::new(sockopt::bind_udp_with_sockopt(
            bind_addr, true, sock_cfg, 0,
        )?);
        let local_addr = udp.local_addr().ok();
        let pkt_conn: Arc<dyn PacketConn> =
            Arc::new(OsUdpPacketConn::new(Arc::clone(&udp), instance.clone()));

        let cancel = env.instance_cancel().child_token();
        let loop_cancel = cancel.clone();
        let recv_sock = Arc::clone(&udp);

        // REV-P0-09: Defer the first `recv_from` briefly so the caller receives `(handle, pkt_conn)`
        // and stores `pkt_conn` into its shared holder before `on_packet` can fire on another worker
        // thread. Any datagrams arriving during this 1ms window remain safely buffered in OS SO_RCVBUF.
        tokio::spawn(async move {
            tokio::select! {
                _ = loop_cancel.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_millis(1)) => {}
            }
            let mut buf = vec![0u8; 65536];
            loop {
                #[cfg(target_os = "linux")]
                if want_orig_dst {
                    tokio::select! {
                        _ = loop_cancel.cancelled() => break,
                        ready = recv_sock.readable() => {
                            if ready.is_err() {
                                break;
                            }
                            match sockopt::try_recv_udp_with_orig_dst(&recv_sock, &mut buf) {
                                Ok((n, src, orig_dst)) => {
                                    on_packet(buf[..n].to_vec(), src, orig_dst);
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                                Err(_) => continue,
                            }
                        }
                    }
                    continue;
                }

                let _ = want_orig_dst;
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    res = recv_sock.recv_from(&mut buf) => {
                        match res {
                            Ok((n, src)) => on_packet(buf[..n].to_vec(), src, None),
                            Err(_) => continue,
                        }
                    }
                }
            }
        });

        let handle = Box::new(internet::SimpleCancelListener {
            local_addr,
            cancel,
        });
        Ok((handle, pkt_conn))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_udp_datagram_and_stream_adapter_loopback() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let (listener, hub_conn) = internet::listen_datagram(
            "127.0.0.1:0".parse().unwrap(),
            None,
            &env,
            &inst.handle(),
            Arc::new(move |payload, src, _orig_dst| {
                let _ = tx.try_send((payload, src));
            }),
        )
        .await
        .unwrap();

        let listen_addr = listener.local_addr().unwrap();
        let hub_clone = Arc::clone(&hub_conn);
        tokio::spawn(async move {
            while let Some((data, src)) = rx.recv().await {
                let _ = hub_clone
                    .send_to(&data, &Destination::from_socket_addr(Network::Udp, src))
                    .await;
            }
        });

        // 1. Test `dial_datagram`
        let client_pkt = internet::dial_datagram(
            &SessionContext::new(),
            None,
            None,
            &env,
            &inst.handle(),
        )
        .await
        .unwrap();
        let target_dest = Destination::from_socket_addr(Network::Udp, listen_addr);
        client_pkt.send_to(b"hello-udp", &target_dest).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (n, from) = client_pkt.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"hello-udp");
        assert_eq!(from.to_socket_addr(), Some(listen_addr));

        // 2. Test stream-over-UDP `dial_stream`
        let (mut udp_stream, _) = UdpTransport
            .dial_stream(
                &SessionContext::new(),
                target_dest,
                None,
                &env,
                &inst.handle(),
            )
            .await
            .unwrap();
        udp_stream.write_all(b"stream-udp").await.unwrap();
        let n2 = udp_stream.read(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n2], b"stream-udp");

        listener.close().await.unwrap();
    }
}
