//! DNS port-53 intercepting Outbound Proxy (`proxy/dns/**`).
//!
//! Features:
//! - Parses DNS wire queries via `hickory-proto` on both raw UDP datagrams and 2B-BE-length-prefixed TCP DNS streams
//! - Synthesizes `A` / `AAAA` DNS wire responses via `DnsClient::lookup_ip` (`fake_enable: true`)
//!   whenever `!dns_client.is_own_link(&ctx)` (preventing self-recursion deadlocks)
//! - Configurable `override_response_ttl` / `response_ttl` (default `600s`)
//! - Configurable `non_ip_query` policy:
//!   - `"drop"`: drop non-A/AAAA queries silently
//!   - `"reject"`: synthesize `RCODE = NotImp` (`4`)
//!   - `"skip"` / `""` (default passthrough): forward raw DNS query upstream via lazy `dialer.dial`
//!     with automatic UDP <-> TCP 2B-length-prefix framing translation!

use async_trait::async_trait;
use hickory_proto::op::{Header, Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use prost_types::Any;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use v2ray_common::{
    ActivityTimer, Address, Destination, IoBuffer, Link, MultiBuffer, Network, PipeReader,
    PipeWriter, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    BoxedTransportStream, ComponentRegistry, Dialer, DnsClient, InstanceHandle, IpOption,
    OutboundProxy, PolicyManager, ProxyEnv, SessionPolicy,
};
use v2ray_proto::v2ray::core::common::net as proto_net;
use v2ray_proto::v2ray::core::proxy::dns::{Config, SimplifiedConfig};
use v2ray_proto::{pack_any, unpack_any};

const DEFAULT_DNS_TTL: u32 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonIpQueryAction {
    Passthrough,
    Drop,
    RejectNotImp,
}

impl NonIpQueryAction {
    fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "drop" => Self::Drop,
            "reject" => Self::RejectNotImp,
            // `"skip"` or `""` passes non-IP queries (`MX`, `TXT`, `HTTPS`, etc.) through `dialer`!
            _ => Self::Passthrough,
        }
    }
}

pub struct DnsOutbound {
    server_net_override: Option<Network>,
    server_addr_override: Option<Address>,
    server_port_override: Option<u16>,
    user_level: u32,
    override_ttl: Option<u32>,
    non_ip_action: NonIpQueryAction,
    instance: InstanceHandle,
}

impl DnsOutbound {
    pub fn new(cfg: &Config, instance: InstanceHandle) -> V2Result<Self> {
        let mut server_net_override = None;
        let mut server_addr_override = None;
        let mut server_port_override = None;
        if let Some(ep) = &cfg.server {
            if ep.network != proto_net::Network::Unknown as i32 {
                server_net_override = Network::from_proto(ep.network);
            }
            if let Some(a) = &ep.address {
                server_addr_override = Some(Address::from_proto(a)?);
            }
            if ep.port != 0 {
                server_port_override = Some(
                    u16::try_from(ep.port)
                        .map_err(|_| V2Error::config("DNS outbound server port out of range"))?,
                );
            }
        }
        let override_ttl = if cfg.override_response_ttl {
            Some(cfg.response_ttl)
        } else {
            None
        };
        Ok(Self {
            server_net_override,
            server_addr_override,
            server_port_override,
            user_level: cfg.user_level,
            override_ttl,
            non_ip_action: NonIpQueryAction::parse(&cfg.non_ip_query),
            instance,
        })
    }

    fn policy(&self) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(self.user_level))
    }

    fn upstream_dest(&self, original: &Destination) -> Destination {
        Destination::new(
            self.server_net_override.unwrap_or(original.network),
            self.server_addr_override
                .clone()
                .unwrap_or_else(|| original.address.clone()),
            if let Some(p) = self.server_port_override {
                p
            } else if original.port != 0 {
                original.port
            } else {
                53
            },
        )
    }

    fn effective_ttl(&self) -> u32 {
        self.override_ttl.unwrap_or(DEFAULT_DNS_TTL)
    }
}

struct DnsLinkReader {
    reader: PipeReader,
    is_tcp: bool,
    pending_datagrams: Vec<Vec<u8>>,
    tcp_buf: Vec<u8>,
}

impl DnsLinkReader {
    fn new(reader: PipeReader, is_tcp: bool) -> Self {
        Self {
            reader,
            is_tcp,
            pending_datagrams: Vec::new(),
            tcp_buf: Vec::new(),
        }
    }

    async fn next_message(&mut self) -> V2Result<Option<Vec<u8>>> {
        loop {
            if !self.is_tcp {
                if !self.pending_datagrams.is_empty() {
                    return Ok(Some(self.pending_datagrams.remove(0)));
                }
                let Some(mb) = self.reader.read_multi_buffer().await? else {
                    return Ok(None);
                };
                for b in mb {
                    if !b.is_empty() {
                        self.pending_datagrams.push(b.as_slice().to_vec());
                    }
                }
            } else {
                if self.tcp_buf.len() >= 2 {
                    let mlen = u16::from_be_bytes([self.tcp_buf[0], self.tcp_buf[1]]) as usize;
                    if self.tcp_buf.len() >= 2 + mlen {
                        let frame: Vec<u8> = self.tcp_buf.drain(..2 + mlen).collect();
                        return Ok(Some(frame[2..].to_vec()));
                    }
                }
                let Some(mb) = self.reader.read_multi_buffer().await? else {
                    return Ok(None);
                };
                for b in mb {
                    self.tcp_buf.extend_from_slice(b.as_slice());
                }
            }
        }
    }
}

async fn write_dns_message_to_link(
    writer: &PipeWriter,
    is_tcp: bool,
    raw_dns: &[u8],
) -> V2Result<()> {
    let mut mb = MultiBuffer::new();
    if is_tcp {
        if raw_dns.len() > u16::MAX as usize {
            return Err(V2Error::protocol("DNS TCP message exceeds 65535 bytes"));
        }
        let mut framed = Vec::with_capacity(2 + raw_dns.len());
        framed.extend_from_slice(&(raw_dns.len() as u16).to_be_bytes());
        framed.extend_from_slice(raw_dns);
        mb.push(IoBuffer::from_slice(&framed));
    } else {
        mb.push(IoBuffer::from_slice(raw_dns));
    }
    writer.write_multi_buffer(mb).await
}

async fn write_dns_message_to_conn<W: AsyncWrite + Unpin>(
    writer: &mut W,
    is_tcp: bool,
    raw_dns: &[u8],
) -> V2Result<()> {
    if is_tcp {
        if raw_dns.len() > u16::MAX as usize {
            return Err(V2Error::protocol("DNS TCP message exceeds 65535 bytes"));
        }
        writer
            .write_all(&(raw_dns.len() as u16).to_be_bytes())
            .await?;
    }
    writer.write_all(raw_dns).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_dns_message_from_conn<R: AsyncRead + Unpin>(
    reader: &mut R,
    is_tcp: bool,
) -> V2Result<Option<Vec<u8>>> {
    if is_tcp {
        let mut len_b = [0u8; 2];
        match reader.read_exact(&mut len_b).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(V2Error::Io(e)),
        }
        let mlen = u16::from_be_bytes(len_b) as usize;
        let mut msg = vec![0u8; mlen];
        reader.read_exact(&mut msg).await?;
        Ok(Some(msg))
    } else {
        let mut buf = vec![0u8; 65536];
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.truncate(n);
        Ok(Some(buf))
    }
}

fn synthesize_error_reply(req: &Message, code: ResponseCode) -> V2Result<Vec<u8>> {
    let mut resp = Message::new();
    let mut hdr = Header::response_from_request(req.header());
    hdr.set_MessageType_or_default();
    hdr.set_message_type(MessageType::Response);
    hdr.set_recursion_available(true);
    hdr.set_response_code(code);
    resp.set_header(hdr);
    for q in req.queries() {
        resp.add_query(q.clone());
    }
    resp.to_vec()
        .map_err(|e| V2Error::protocol(format!("DNS response encode error: {e}")))
}

trait HeaderExt {
    #[allow(non_snake_case)]
    fn set_MessageType_or_default(&mut self) {}
}
impl HeaderExt for Header {}

async fn synthesize_ip_reply(
    dns_client: &dyn DnsClient,
    req: &Message,
    q_name: &Name,
    q_type: RecordType,
    ttl: u32,
) -> V2Result<Vec<u8>> {
    let domain = q_name.to_ascii();
    let domain_trimmed = domain.trim_end_matches('.');
    let opt = IpOption {
        ipv4_enable: q_type == RecordType::A,
        ipv6_enable: q_type == RecordType::AAAA,
        // Enable FakeDNS synthesis when configured on `app/dns` (`proxy/dns/dns.go:65-68`).
        fake_enable: true,
    };

    let mut resp = Message::new();
    let mut hdr = Header::response_from_request(req.header());
    hdr.set_message_type(MessageType::Response);
    hdr.set_recursion_available(true);

    match dns_client.lookup_ip(domain_trimmed, opt).await {
        Ok(ips) => {
            hdr.set_response_code(ResponseCode::NoError);
            resp.set_header(hdr);
            for q in req.queries() {
                resp.add_query(q.clone());
            }
            for ip in ips {
                match (q_type, ip) {
                    (RecordType::A, IpAddr::V4(v4)) => {
                        resp.add_answer(Record::from_rdata(
                            q_name.clone(),
                            ttl,
                            RData::A(A(v4)),
                        ));
                    }
                    (RecordType::AAAA, IpAddr::V6(v6)) => {
                        resp.add_answer(Record::from_rdata(
                            q_name.clone(),
                            ttl,
                            RData::AAAA(AAAA(v6)),
                        ));
                    }
                    _ => {}
                }
            }
        }
        Err(V2Error::NotFound(_)) => {
            hdr.set_response_code(ResponseCode::NXDomain);
            resp.set_header(hdr);
            for q in req.queries() {
                resp.add_query(q.clone());
            }
        }
        Err(_) => {
            hdr.set_response_code(ResponseCode::ServFail);
            resp.set_header(hdr);
            for q in req.queries() {
                resp.add_query(q.clone());
            }
        }
    }

    let _ = DNSClass::IN;
    resp.to_vec()
        .map_err(|e| V2Error::protocol(format!("DNS IP answer encode error: {e}")))
}

#[async_trait]
impl OutboundProxy for DnsOutbound {
    async fn process(
        &self,
        ctx: &mut SessionContext,
        link: Link,
        dialer: &dyn Dialer,
    ) -> V2Result<()> {
        let orig_target = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("DNS outbound target not specified"))?;

        let dns_client = self
            .instance
            .get_feature::<dyn DnsClient>()
            .ok_or_else(|| V2Error::MissingFeature("DnsClient".into()))?;

        let src_is_tcp = orig_target.network == Network::Tcp;
        let upstream_dest = self.upstream_dest(&orig_target);
        let upstream_is_tcp = upstream_dest.network == Network::Tcp;
        let is_own_link = dns_client.is_own_link(ctx);
        let ttl = self.effective_ttl();
        let policy = self.policy();

        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let mut msg_reader = DnsLinkReader::new(link.reader.clone(), src_is_tcp);
        let link_writer = link.writer.clone();

        // Lazy upstream connection (only dialed if `is_own_link` or a non-IP query requires passthrough!).
        let upstream_writer: Arc<AsyncMutex<Option<tokio::io::WriteHalf<BoxedTransportStream>>>> =
            Arc::new(AsyncMutex::new(None));
        let mut upstream_rx_task = None;

        let loop_res = async {
            while let Some(raw_query) = tokio::select! {
                () = ctx.cancel.cancelled() => return Err(V2Error::Canceled),
                () = cancel.cancelled() => return Err(V2Error::Timeout),
                m = msg_reader.next_message() => m,
            }? {
                timer.update();

                if !is_own_link {
                    match Message::from_vec(&raw_query) {
                        Ok(parsed) => {
                            if let Some(q) = parsed.queries().first() {
                                let qtype = q.query_type();
                                if matches!(qtype, RecordType::A | RecordType::AAAA) {
                                    let reply = synthesize_ip_reply(
                                        dns_client.as_ref(),
                                        &parsed,
                                        q.name(),
                                        qtype,
                                        ttl,
                                    )
                                    .await?;
                                    write_dns_message_to_link(&link_writer, src_is_tcp, &reply)
                                        .await?;
                                    continue;
                                }
                            }
                            match self.non_ip_action {
                                NonIpQueryAction::Drop => continue,
                                NonIpQueryAction::RejectNotImp => {
                                    let reply = synthesize_error_reply(
                                        &parsed,
                                        ResponseCode::NotImp,
                                    )?;
                                    write_dns_message_to_link(&link_writer, src_is_tcp, &reply)
                                        .await?;
                                    continue;
                                }
                                NonIpQueryAction::Passthrough => {}
                            }
                        }
                        Err(_) => {
                            continue;
                        }
                    }
                }

                // Lazy-dial upstream DNS server for passthrough (`is_own_link` or `NonIpQueryAction::Passthrough`).
                let mut uw_guard = upstream_writer.lock().await;
                if uw_guard.is_none() {
                    let (conn, _meta) = dialer.dial(ctx, upstream_dest.clone()).await?;
                    let (mut c_read, c_write) = tokio::io::split(conn);
                    let lw_bg = link_writer.clone();
                    let t_bg = timer.clone();
                    upstream_rx_task = Some(tokio::spawn(async move {
                        while let Ok(Some(resp_msg)) =
                            read_dns_message_from_conn(&mut c_read, upstream_is_tcp).await
                        {
                            t_bg.update();
                            if write_dns_message_to_link(&lw_bg, src_is_tcp, &resp_msg)
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }));
                    *uw_guard = Some(c_write);
                }
                if let Some(w) = uw_guard.as_mut() {
                    write_dns_message_to_conn(w, upstream_is_tcp, &raw_query).await?;
                }
            }
            Ok::<(), V2Error>(())
        }
        .await;

        // If an upstream passthrough task was spawned, give in-flight responses a moment or await EOF when half-closed.
        {
            let mut uw_guard = upstream_writer.lock().await;
            if let Some(mut w) = uw_guard.take() {
                let _ = w.shutdown().await;
            }
        }
        if let Some(rx_handle) = upstream_rx_task {
            let _ = tokio::time::timeout(policy.timeouts.downlink_only, rx_handle).await;
        }

        timer.cancel();
        link.writer.close();
        loop_res
    }
}

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_outbound_proxy(
        <Config as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: Config = unpack_any(any)?;
            Ok(Arc::new(DnsOutbound::new(&cfg, handle)?))
        },
    );

    reg.register_simplified_converter(
        <SimplifiedConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: SimplifiedConfig = unpack_any(any)?;
            Ok(pack_any(&Config {
                server: None,
                user_level: 0,
                override_response_ttl: sim.override_response_ttl,
                response_ttl: sim.response_ttl,
                non_ip_query: String::new(),
            }))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::rdata::TXT;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use v2ray_common::{link_pair, ConnectionMeta, OutboundSessionInfo, PipeOptions};
    use v2ray_core::Feature;

    struct MockDnsFeature;
    impl Feature for MockDnsFeature {
        fn name(&self) -> &'static str {
            "mock-dns-feature"
        }
    }
    #[async_trait]
    impl DnsClient for MockDnsFeature {
        async fn lookup_ip(&self, domain: &str, opt: IpOption) -> V2Result<Vec<IpAddr>> {
            assert!(opt.fake_enable);
            if domain == "v2fly.org" {
                let mut out = Vec::new();
                if opt.ipv4_enable {
                    out.push(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)));
                }
                if opt.ipv6_enable {
                    out.push(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77)));
                }
                return Ok(out);
            }
            Err(V2Error::NotFound(domain.into()))
        }
    }

    struct UpstreamTxtDnsDialer;
    #[async_trait]
    impl Dialer for UpstreamTxtDnsDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            let (c, mut s) = tokio::io::duplex(16384);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                if let Ok(n) = s.read(&mut buf).await {
                    if n > 0 {
                        let req = Message::from_vec(&buf[..n]).unwrap();
                        let mut resp = Message::new();
                        let mut hdr = Header::response_from_request(req.header());
                        hdr.set_message_type(MessageType::Response);
                        resp.set_header(hdr);
                        for q in req.queries() {
                            resp.add_query(q.clone());
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                120,
                                RData::TXT(TXT::new(vec!["passthrough-ok".into()])),
                            ));
                        }
                        let _ = s.write_all(&resp.to_vec().unwrap()).await;
                    }
                }
                let _ = s.shutdown().await;
            });
            Ok((Box::new(c), ConnectionMeta::default()))
        }
    }

    #[tokio::test]
    async fn dns_outbound_udp_and_tcp_a_aaaa_synthesis_and_non_ip_passthrough() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();
        let dns_feat = Arc::new(MockDnsFeature);
        handle
            .add_feature::<dyn DnsClient>(Arc::clone(&dns_feat) as _, dns_feat)
            .unwrap();

        let dns_out = DnsOutbound::new(
            &Config {
                server: None,
                user_level: 0,
                override_response_ttl: true,
                response_ttl: 42,
                non_ip_query: String::new(), // passthrough non-IP queries!
            },
            handle,
        )
        .unwrap();

        // 1. UDP A query synthesized locally + TXT query passed through `dialer`!
        {
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::udp(
                Address::parse("8.8.8.8"),
                53,
            )));

            let mut q_a = Message::new();
            q_a.set_id(0x1234);
            q_a.set_recursion_desired(true);
            q_a.add_query(Query::query(
                Name::from_ascii("v2fly.org.").unwrap(),
                RecordType::A,
            ));

            let mut q_txt = Message::new();
            q_txt.set_id(0x5678);
            q_txt.set_recursion_desired(true);
            q_txt.add_query(Query::query(
                Name::from_ascii("v2fly.org.").unwrap(),
                RecordType::TXT,
            ));

            let mut mb = MultiBuffer::new();
            mb.push(IoBuffer::from_slice(&q_a.to_vec().unwrap()));
            mb.push(IoBuffer::from_slice(&q_txt.to_vec().unwrap()));
            app_l.writer.write_multi_buffer(mb).await.unwrap();
            app_l.writer.close();

            dns_out
                .process(&mut ctx, proxy_l, &UpstreamTxtDnsDialer)
                .await
                .unwrap();

            let mut answers = Vec::new();
            while let Some(rmb) = app_l.reader.read_multi_buffer().await.unwrap() {
                for b in rmb {
                    answers.push(Message::from_vec(b.as_slice()).unwrap());
                }
            }
            assert_eq!(answers.len(), 2);
            assert_eq!(answers[0].id(), 0x1234);
            assert_eq!(answers[0].answers()[0].ttl(), 42);
            assert_eq!(
                answers[0].answers()[0].data(),
                Some(&RData::A(A(Ipv4Addr::new(198, 51, 100, 77))))
            );
            assert_eq!(answers[1].id(), 0x5678);
            assert_eq!(answers[1].answers().len(), 1);
        }

        // 2. 2B-BE-length-prefixed TCP DNS AAAA query synthesis!
        {
            let (app_l, proxy_l) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                Address::parse("8.8.8.8"),
                53,
            )));
            let mut q6 = Message::new();
            q6.set_id(0x9ABC);
            q6.add_query(Query::query(
                Name::from_ascii("v2fly.org.").unwrap(),
                RecordType::AAAA,
            ));
            let raw = q6.to_vec().unwrap();
            let mut tcp_framed = (raw.len() as u16).to_be_bytes().to_vec();
            tcp_framed.extend_from_slice(&raw);

            let mut mb = MultiBuffer::new();
            mb.push(IoBuffer::from_slice(&tcp_framed));
            app_l.writer.write_multi_buffer(mb).await.unwrap();
            app_l.writer.close();

            dns_out
                .process(&mut ctx, proxy_l, &UpstreamTxtDnsDialer)
                .await
                .unwrap();

            let rmb = app_l.reader.read_multi_buffer().await.unwrap().unwrap();
            let bytes = v2ray_common::multi_buffer_to_vec(&rmb);
            let resp_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
            let resp_msg = Message::from_vec(&bytes[2..2 + resp_len]).unwrap();
            assert_eq!(resp_msg.id(), 0x9ABC);
            assert_eq!(
                resp_msg.answers()[0].data(),
                Some(&RData::AAAA(AAAA(Ipv6Addr::new(
                    0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77
                ))))
            );
        }
    }
}
