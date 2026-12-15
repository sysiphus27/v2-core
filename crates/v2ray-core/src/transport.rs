use crate::env::TransportEnv;
use crate::kernel::InstanceHandle;
use async_trait::async_trait;
use prost_types::Any;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use v2ray_common::{ConnectionMeta, Destination, SessionContext, V2Error, V2Result};
use v2ray_proto::v2ray::core::transport::internet::StreamConfig;

/// Trait alias for bidirectional async byte streams across all transport and security layers.
pub trait TransportStream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static> TransportStream for T {}

pub type BoxedTransportStream = Box<dyn TransportStream>;

/// Abstract datagram socket supporting both real OS `UdpSocket` and proxied `PacketAddr` sockets.
#[async_trait]
pub trait PacketConn: Send + Sync + 'static {
    async fn send_to(&self, payload: &[u8], dest: &Destination) -> V2Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> V2Result<(usize, Destination)>;
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    async fn close(&self) -> V2Result<()> {
        Ok(())
    }
}

pub type BoxedPacketConn = Box<dyn PacketConn>;

/// Abstract outbound dialer passed into `OutboundProxy::process`.
#[async_trait]
pub trait Dialer: Send + Sync {
    async fn dial(
        &self,
        ctx: &SessionContext,
        dest: Destination,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)>;

    async fn dial_udp(&self, _ctx: &SessionContext) -> V2Result<BoxedPacketConn> {
        Err(V2Error::Unsupported("dial_udp not supported by this dialer".into()))
    }

    fn dest_ip_address(&self) -> Option<IpAddr> {
        None
    }
}

/// Callback invoked whenever a `TransportListener` accepts a new inbound connection.
pub type OnInboundConnection =
    Arc<dyn Fn(BoxedTransportStream, ConnectionMeta) + Send + Sync + 'static>;

/// Callback invoked whenever a datagram transport hub receives a UDP datagram.
pub type OnInboundDatagram =
    Arc<dyn Fn(Vec<u8>, SocketAddr, Option<Destination>) + Send + Sync + 'static>;

/// Running listener handle returned by `TransportPlugin::listen_stream` or `listen_datagram`.
#[async_trait]
pub trait TransportListener: Send + Sync + 'static {
    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }
    async fn close(&self) -> V2Result<()>;
}

pub type BoxedTransportListener = Box<dyn TransportListener>;

/// Pluggable security wrapper (`tls`, `utls`, `tlsmirror`) layered over raw stream transports.
#[async_trait]
pub trait SecurityEngine: Send + Sync + 'static {
    fn protocol_name(&self) -> &'static str;

    async fn wrap_client(
        &self,
        conn: BoxedTransportStream,
        meta: ConnectionMeta,
        security_settings: &Any,
        server_name_fallback: Option<&str>,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)>;

    async fn wrap_server(
        &self,
        conn: BoxedTransportStream,
        meta: ConnectionMeta,
        security_settings: &Any,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)>;
}

/// Pluggable stream/packet transport (`tcp`, `udp`, `ws`, `httpupgrade`, `grpc`, `h2`, `mkcp`, `quic`, `dtls`, `domainsocket`, `request`, `rrpit`).
#[async_trait]
pub trait TransportPlugin: Send + Sync + 'static {
    fn protocol_name(&self) -> &'static str;

    /// Returns `true` if this transport plugin handles `StreamConfig.security_type`
    /// internally (e.g., QUIC, Hysteria2, HTTP/2, gRPC, WebSocket, HTTPUpgrade, Request),
    /// preventing `internet::{dial_stream, listen_stream}` from wrapping a second TLS layer.
    fn handles_own_security(&self) -> bool {
        false
    }

    async fn dial_stream(
        &self,
        ctx: &SessionContext,
        dest: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)>;

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener>;

    async fn dial_datagram(
        &self,
        _ctx: &SessionContext,
        _bind_local: Option<SocketAddr>,
        _stream_config: Option<&StreamConfig>,
        _env: &TransportEnv,
        _instance: &InstanceHandle,
    ) -> V2Result<BoxedPacketConn> {
        Err(V2Error::Unsupported(format!(
            "transport `{}` does not support raw datagram sockets",
            self.protocol_name()
        )))
    }

    async fn listen_datagram(
        &self,
        _bind_addr: SocketAddr,
        _stream_config: Option<&StreamConfig>,
        _env: &TransportEnv,
        _instance: &InstanceHandle,
        _on_packet: OnInboundDatagram,
    ) -> V2Result<(BoxedTransportListener, Arc<dyn PacketConn>)> {
        Err(V2Error::Unsupported(format!(
            "transport `{}` does not support listening raw datagrams",
            self.protocol_name()
        )))
    }
}
