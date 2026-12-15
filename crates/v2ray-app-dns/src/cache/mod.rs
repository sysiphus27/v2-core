use ahash::AHashMap;
use async_trait::async_trait;
use dashmap::DashMap;
use futures::future::{BoxFuture, FutureExt, Shared};
use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use hickory_proto::serialize::binary::BinDecodable;
use parking_lot::Mutex;
use rand::Rng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use v2ray_common::{V2Error, V2Result};
use v2ray_core::IpOption;

pub const DEFAULT_ZERO_OR_NEGATIVE_TTL_SECS: u32 = 600;
pub const DEFAULT_DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(4);
pub const EDNS0_MAX_PAYLOAD: u16 = 1350;

/// Abstract wire-level DNS request/response transport (`UDP`, `TCP`, `DoH`, `DoQ`).
#[async_trait]
pub trait DnsWireTransport: Send + Sync + 'static {
    fn transport_name(&self) -> &str;

    /// If `true` (e.g. RFC 9250 DoQ and RFC 8484 DoH), the DNS header transaction ID MUST be `0`.
    fn uses_zero_req_id(&self) -> bool {
        false
    }

    async fn exchange(
        &self,
        req_wire: &[u8],
        inbound_tag: &str,
        timeout_budget: Duration,
    ) -> V2Result<Vec<u8>>;
}

/// Normalize a domain string into a trailing-dot FQDN (`"example.com."`).
pub fn to_fqdn(domain: &str) -> String {
    let trimmed = domain.trim();
    if trimmed.ends_with('.') {
        trimmed.to_ascii_lowercase()
    } else {
        format!("{}.", trimmed.to_ascii_lowercase())
    }
}

/// Truncate an EDNS0 Client Subnet IP to `/24` (IPv4) or `/96` (IPv6) per V2Ray `genEDNS0Options`.
pub fn mask_edns0_client_ip(ip: IpAddr) -> (IpAddr, u8) {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], 0)), 24)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                let o = mapped.octets();
                return (IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], 0)), 24);
            }
            let mut o = v6.octets();
            o[12..16].fill(0);
            (IpAddr::V6(Ipv6Addr::from(o)), 96)
        }
    }
}

/// Encode a standard DNS wire query (`A` or `AAAA`) with optional RFC 7871 EDNS0 Client Subnet (`0x08`).
pub fn encode_dns_query(
    domain: &str,
    qtype: RecordType,
    req_id: u16,
    client_ip: Option<IpAddr>,
) -> V2Result<Vec<u8>> {
    let fqdn = to_fqdn(domain);
    let name = Name::from_str(&fqdn)
        .map_err(|e| V2Error::protocol(format!("invalid DNS query domain `{domain}`: {e}")))?;

    let mut header = Header::new();
    header.set_id(req_id);
    header.set_message_type(MessageType::Query);
    header.set_op_code(OpCode::Query);
    header.set_recursion_desired(true);

    let mut query = Query::query(name, qtype);
    query.set_query_class(DNSClass::IN);

    let mut msg = Message::new();
    msg.set_header(header);
    msg.add_query(query);

    if let Some(cip) = client_ip {
        let (masked_ip, source_prefix) = mask_edns0_client_ip(cip);
        let mut edns = Edns::new();
        edns.set_max_payload(EDNS0_MAX_PAYLOAD);
        edns.set_version(0);
        edns.set_dnssec_ok(true);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                masked_ip,
                source_prefix,
                0,
            )));
        msg.set_edns(edns);
    }

    msg.to_vec()
        .map_err(|e| V2Error::protocol(format!("failed to serialize DNS query: {e}")))
}

#[derive(Debug, Clone)]
pub struct ParsedDnsResponse {
    pub req_id: u16,
    pub rcode: ResponseCode,
    pub ips: Vec<IpAddr>,
    pub ttl_secs: u32,
}

/// Parse a wire-format DNS response, normalizing `TTL == 0` and negative responses (`NXDOMAIN`) to `600s`
/// (mirrors Go `app/dns/dnscommon.go:parseResponse`).
pub fn decode_dns_response(
    wire: &[u8],
    expected_type: RecordType,
) -> V2Result<ParsedDnsResponse> {
    let msg = Message::from_bytes(wire)
        .map_err(|e| V2Error::protocol(format!("failed to decode DNS wire response: {e}")))?;

    let rcode = msg.response_code();
    let mut min_ttl = DEFAULT_ZERO_OR_NEGATIVE_TTL_SECS;
    let mut ips = Vec::new();

    for ans in msg.answers() {
        let raw_ttl = ans.ttl();
        let norm_ttl = if raw_ttl == 0 {
            DEFAULT_ZERO_OR_NEGATIVE_TTL_SECS
        } else {
            raw_ttl
        };
        if norm_ttl < min_ttl {
            min_ttl = norm_ttl;
        }

        match (expected_type, ans.data()) {
            (RecordType::A, Some(RData::A(a))) => {
                ips.push(IpAddr::V4(a.0));
            }
            (RecordType::AAAA, Some(RData::AAAA(aaaa))) => {
                ips.push(IpAddr::V6(aaaa.0));
            }
            _ => {}
        }
    }

    Ok(ParsedDnsResponse {
        req_id: msg.id(),
        rcode,
        ips,
        ttl_secs: min_ttl,
    })
}

// ============================================================================
// Singleflight + TTL & Negative-Cache `CachedTransportResolver`
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsCacheKey {
    pub fqdn: Arc<str>,
    pub qtype: RecordType,
}

#[derive(Debug, Clone)]
pub struct CachedDnsRecord {
    pub ips: Vec<IpAddr>,
    pub rcode: ResponseCode,
    pub expires_at: Instant,
}

impl CachedDnsRecord {
    fn to_result(&self) -> V2Result<Vec<IpAddr>> {
        if self.rcode != ResponseCode::NoError {
            return Err(V2Error::Protocol(format!(
                "authoritative DNS RCode error: {:?}",
                self.rcode
            )));
        }
        Ok(self.ips.clone())
    }
}

#[derive(Debug, Clone)]
enum CoalescedError {
    Timeout,
    Canceled,
    Protocol(String),
    Io(String),
    Other(String),
}

impl CoalescedError {
    fn from_v2(err: &V2Error) -> Self {
        match err {
            V2Error::Timeout => Self::Timeout,
            V2Error::Canceled => Self::Canceled,
            V2Error::Protocol(s) => Self::Protocol(s.clone()),
            V2Error::Io(e) => Self::Io(e.to_string()),
            other => Self::Other(other.to_string()),
        }
    }

    fn into_v2(self) -> V2Error {
        match self {
            Self::Timeout => V2Error::Timeout,
            Self::Canceled => V2Error::Canceled,
            Self::Protocol(s) => V2Error::Protocol(s),
            Self::Io(s) => V2Error::Io(std::io::Error::other(s)),
            Self::Other(s) => V2Error::Other(s),
        }
    }
}

type SharedInflight =
    Shared<BoxFuture<'static, Result<Arc<CachedDnsRecord>, CoalescedError>>>;

type InflightMap = Arc<Mutex<AHashMap<DnsCacheKey, (u64, SharedInflight)>>>;

struct InflightCleanupGuard {
    map: InflightMap,
    key: DnsCacheKey,
    flight_id: u64,
}

impl Drop for InflightCleanupGuard {
    fn drop(&mut self) {
        let mut g = self.map.lock();
        if g.get(&self.key).is_some_and(|(id, _)| *id == self.flight_id) {
            g.remove(&self.key);
        }
    }
}

/// Transport-agnostic DNS resolver layering TTL caching, negative `NXDOMAIN` caching,
/// and true Singleflight concurrent request coalescing over any `DnsWireTransport`.
pub struct CachedTransportResolver {
    transport: Arc<dyn DnsWireTransport>,
    cache: Arc<DashMap<DnsCacheKey, Arc<CachedDnsRecord>>>,
    inflight: InflightMap,
    next_flight_id: AtomicU64,
}

impl CachedTransportResolver {
    pub fn new(transport: Arc<dyn DnsWireTransport>) -> Self {
        Self {
            transport,
            cache: Arc::new(DashMap::new()),
            inflight: Arc::new(Mutex::new(AHashMap::new())),
            next_flight_id: AtomicU64::new(1),
        }
    }

    #[inline]
    pub fn name(&self) -> &str {
        self.transport.transport_name()
    }

    #[inline]
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    #[inline]
    pub fn inflight_len(&self) -> usize {
        self.inflight.lock().len()
    }

    pub fn evict_expired(&self) -> usize {
        let now = Instant::now();
        let before = self.cache.len();
        self.cache.retain(|_, rec| rec.expires_at > now);
        before.saturating_sub(self.cache.len())
    }

    pub async fn query_ip(
        &self,
        domain: &str,
        client_ip: Option<IpAddr>,
        opt: IpOption,
        inbound_tag: &str,
        disable_cache: bool,
        timeout_budget: Duration,
    ) -> V2Result<Vec<IpAddr>> {
        match (opt.ipv4_enable, opt.ipv6_enable) {
            (true, true) => {
                let (r4, r6) = tokio::join!(
                    self.query_single_record(
                        domain,
                        RecordType::A,
                        client_ip,
                        inbound_tag,
                        disable_cache,
                        timeout_budget,
                    ),
                    self.query_single_record(
                        domain,
                        RecordType::AAAA,
                        client_ip,
                        inbound_tag,
                        disable_cache,
                        timeout_budget,
                    )
                );
                let mut combined = Vec::new();
                let mut last_err = None;
                match r4 {
                    Ok(v4s) => combined.extend(v4s),
                    Err(e) => last_err = Some(e),
                }
                match r6 {
                    Ok(v6s) => combined.extend(v6s),
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
                if !combined.is_empty() {
                    Ok(combined)
                } else if let Some(e) = last_err {
                    Err(e)
                } else {
                    Ok(Vec::new())
                }
            }
            (true, false) => {
                self.query_single_record(
                    domain,
                    RecordType::A,
                    client_ip,
                    inbound_tag,
                    disable_cache,
                    timeout_budget,
                )
                .await
            }
            (false, true) => {
                self.query_single_record(
                    domain,
                    RecordType::AAAA,
                    client_ip,
                    inbound_tag,
                    disable_cache,
                    timeout_budget,
                )
                .await
            }
            (false, false) => Ok(Vec::new()),
        }
    }

    async fn query_single_record(
        &self,
        domain: &str,
        qtype: RecordType,
        client_ip: Option<IpAddr>,
        inbound_tag: &str,
        disable_cache: bool,
        timeout_budget: Duration,
    ) -> V2Result<Vec<IpAddr>> {
        let fqdn_str = to_fqdn(domain);
        let key = DnsCacheKey {
            fqdn: Arc::from(fqdn_str.as_str()),
            qtype,
        };

        if !disable_cache {
            if let Some(hit) = self.cache.get(&key) {
                if Instant::now() < hit.expires_at {
                    return hit.to_result();
                }
            }
        }

        if disable_cache {
            let rec = Self::execute_wire_query(
                Arc::clone(&self.transport),
                &fqdn_str,
                qtype,
                client_ip,
                inbound_tag,
                timeout_budget,
            )
            .await?;
            return rec.to_result();
        }

        // Singleflight check-or-insert under short synchronous `parking_lot::Mutex`.
        // REV-P0-19: Execute upstream lookup inside an independent `tokio::spawn` task with a
        // Drop cleanup guard so cancelling or timing out any individual caller NEVER cancels
        // or poisons the shared in-flight lookup or leaks `self.inflight` keys!
        let shared_fut: SharedInflight = {
            let mut map = self.inflight.lock();
            if let Some((_, existing)) = map.get(&key) {
                existing.clone()
            } else {
                let flight_id = self.next_flight_id.fetch_add(1, Ordering::Relaxed);
                let transport = Arc::clone(&self.transport);
                let cache = Arc::clone(&self.cache);
                let inflight_map = Arc::clone(&self.inflight);
                let key_for_task = key.clone();
                let key_for_guard = key.clone();
                let tag_owned = inbound_tag.to_owned();

                let join_handle = tokio::spawn(async move {
                    let _cleanup = InflightCleanupGuard {
                        map: inflight_map,
                        key: key_for_guard,
                        flight_id,
                    };
                    match Self::execute_wire_query(
                        transport,
                        &fqdn_str,
                        qtype,
                        client_ip,
                        &tag_owned,
                        timeout_budget,
                    )
                    .await
                    {
                        Ok(record) => {
                            let arc = Arc::new(record);
                            cache.insert(key_for_task, Arc::clone(&arc));
                            Ok(arc)
                        }
                        Err(err) => {
                            // Propagate upstream error immediately in 0ms to all coalesced callers.
                            Err(CoalescedError::from_v2(&err))
                        }
                    }
                });

                let fut: BoxFuture<'static, Result<Arc<CachedDnsRecord>, CoalescedError>> =
                    Box::pin(async move {
                        match join_handle.await {
                            Ok(res) => res,
                            Err(join_err) => Err(CoalescedError::Other(format!(
                                "DNS singleflight task failed: {join_err}"
                            ))),
                        }
                    });

                let shared = fut.shared();
                map.insert(key, (flight_id, shared.clone()));
                shared
            }
        };

        let record = shared_fut.await.map_err(CoalescedError::into_v2)?;
        record.to_result()
    }

    async fn execute_wire_query(
        transport: Arc<dyn DnsWireTransport>,
        fqdn: &str,
        qtype: RecordType,
        client_ip: Option<IpAddr>,
        inbound_tag: &str,
        timeout_budget: Duration,
    ) -> V2Result<CachedDnsRecord> {
        let req_id = if transport.uses_zero_req_id() {
            0u16
        } else {
            rand::thread_rng().gen()
        };
        let req_wire = encode_dns_query(fqdn, qtype, req_id, client_ip)?;
        let resp_wire = transport
            .exchange(&req_wire, inbound_tag, timeout_budget)
            .await?;
        let parsed = decode_dns_response(&resp_wire, qtype)?;

        if !transport.uses_zero_req_id() && parsed.req_id != req_id {
            return Err(V2Error::protocol(format!(
                "DNS response ID mismatch: expected {req_id}, got {}",
                parsed.req_id
            )));
        }

        let expires_at = Instant::now() + Duration::from_secs(u64::from(parsed.ttl_secs));
        Ok(CachedDnsRecord {
            ips: parsed.ips,
            rcode: parsed.rcode,
            expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::Record;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn edns0_client_subnet_truncates_ipv4_to_24_and_ipv6_to_96() {
        let wire4 = encode_dns_query(
            "cdn.example.com",
            RecordType::A,
            0x1234,
            Some("203.0.113.199".parse().unwrap()),
        )
        .unwrap();
        let parsed4 = Message::from_bytes(&wire4).unwrap();
        assert_eq!(parsed4.id(), 0x1234);
        let edns4 = parsed4.extensions().as_ref().expect("EDNS0 OPT present");
        assert_eq!(edns4.max_payload(), 1350);
        assert!(edns4.dnssec_ok());
        match edns4.option(hickory_proto::rr::rdata::opt::EdnsCode::Subnet) {
            Some(EdnsOption::Subnet(cs)) => {
                assert_eq!(
                    cs,
                    &ClientSubnet::new("203.0.113.0".parse::<IpAddr>().unwrap(), 24, 0)
                );
            }
            other => panic!("expected EDNS0 ClientSubnet option, got {other:?}"),
        }

        let wire6 = encode_dns_query(
            "cdn.example.com",
            RecordType::AAAA,
            0,
            Some("2001:db8:abcd:ef01:1111:2222:3333:4444".parse().unwrap()),
        )
        .unwrap();
        let parsed6 = Message::from_bytes(&wire6).unwrap();
        let edns6 = parsed6.extensions().as_ref().unwrap();
        match edns6.option(hickory_proto::rr::rdata::opt::EdnsCode::Subnet) {
            Some(EdnsOption::Subnet(cs)) => {
                assert_eq!(
                    cs,
                    &ClientSubnet::new(
                        "2001:db8:abcd:ef01:1111:2222::".parse::<IpAddr>().unwrap(),
                        96,
                        0,
                    )
                );
            }
            other => panic!("expected IPv6 EDNS0 ClientSubnet, got {other:?}"),
        }
    }

    struct MockSlowTransport {
        calls: AtomicUsize,
        fail_immediately: bool,
    }

    #[async_trait]
    impl DnsWireTransport for MockSlowTransport {
        fn transport_name(&self) -> &str {
            "mock-slow"
        }

        async fn exchange(
            &self,
            req_wire: &[u8],
            _inbound_tag: &str,
            _timeout_budget: Duration,
        ) -> V2Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            if self.fail_immediately {
                return Err(V2Error::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "upstream refused",
                )));
            }
            let req = Message::from_bytes(req_wire).unwrap();
            let mut resp = Message::new();
            let mut hdr = Header::response_from_request(req.header());
            hdr.set_response_code(ResponseCode::NoError);
            resp.set_header(hdr);
            for q in req.queries() {
                resp.add_query(q.clone());
                if q.query_type() == RecordType::A {
                    resp.add_answer(Record::from_rdata(
                        q.name().clone(),
                        0, // TTL=0 -> normalized to 600s!
                        RData::A(A::new(93, 184, 216, 34)),
                    ));
                }
            }
            Ok(resp.to_vec().unwrap())
        }
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_queries_and_broadcasts_errors_without_hang() {
        // 1. 16 concurrent queries for the same domain MUST coalesce into 1 upstream call!
        let mock_ok = Arc::new(MockSlowTransport {
            calls: AtomicUsize::new(0),
            fail_immediately: false,
        });
        let resolver = Arc::new(CachedTransportResolver::new(Arc::clone(&mock_ok) as _));

        let opt_v4 = IpOption {
            ipv4_enable: true,
            ipv6_enable: false,
            fake_enable: false,
        };
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let r = Arc::clone(&resolver);
            tasks.push(tokio::spawn(async move {
                r.query_ip(
                    "singleflight.example.com",
                    None,
                    opt_v4,
                    "dns-tag",
                    false,
                    Duration::from_secs(4),
                )
                .await
            }));
        }
        for t in tasks {
            let ips = t.await.unwrap().unwrap();
            assert_eq!(ips, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        }
        assert_eq!(mock_ok.calls.load(Ordering::SeqCst), 1);

        // Subsequent query hits TTL=600s cache -> still 1 upstream call!
        let cached_ips = resolver
            .query_ip(
                "singleflight.example.com",
                None,
                opt_v4,
                "dns-tag",
                false,
                Duration::from_secs(4),
            )
            .await
            .unwrap();
        assert_eq!(cached_ips.len(), 1);
        assert_eq!(mock_ok.calls.load(Ordering::SeqCst), 1);

        // 2. Upstream transport failure MUST broadcast immediately (~30ms) instead of hanging 4 seconds!
        let mock_err = Arc::new(MockSlowTransport {
            calls: AtomicUsize::new(0),
            fail_immediately: true,
        });
        let err_resolver = Arc::new(CachedTransportResolver::new(Arc::clone(&mock_err) as _));
        let started = Instant::now();
        let (e1, e2) = tokio::join!(
            err_resolver.query_ip(
                "fail.example.com",
                None,
                opt_v4,
                "dns-tag",
                false,
                Duration::from_secs(4),
            ),
            err_resolver.query_ip(
                "fail.example.com",
                None,
                opt_v4,
                "dns-tag",
                false,
                Duration::from_secs(4),
            )
        );
        assert!(e1.is_err() && e2.is_err());
        assert_eq!(mock_err.calls.load(Ordering::SeqCst), 1);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "error must broadcast immediately without 4s timeout hang"
        );
    }

    #[tokio::test]
    async fn singleflight_caller_cancellation_never_poisons_peers_or_leaks_inflight() {
        let mock = Arc::new(MockSlowTransport {
            calls: AtomicUsize::new(0),
            fail_immediately: false,
        });
        let resolver = Arc::new(CachedTransportResolver::new(Arc::clone(&mock) as _));
        let opt_v4 = IpOption {
            ipv4_enable: true,
            ipv6_enable: false,
            fake_enable: false,
        };

        // 1. Caller 1 initiates the lookup and cancels after 5ms (while upstream takes 30ms).
        //    Caller 2 joins concurrently and MUST succeed using the SAME single upstream query!
        let r1 = Arc::clone(&resolver);
        let r2 = Arc::clone(&resolver);
        let c1 = tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(5),
                r1.query_ip(
                    "cancel-peer.example.com",
                    None,
                    opt_v4,
                    "dns-tag",
                    false,
                    Duration::from_secs(4),
                ),
            )
            .await;
        });
        let c2 = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(2)).await;
            r2.query_ip(
                "cancel-peer.example.com",
                None,
                opt_v4,
                "dns-tag",
                false,
                Duration::from_secs(4),
            )
            .await
        });
        c1.await.unwrap();
        let ips = c2.await.unwrap().unwrap();
        assert_eq!(ips, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
        assert_eq!(resolver.inflight_len(), 0);

        // 2. Lone caller cancels immediately; background spawned task MUST still complete,
        //    clean up `inflight`, and populate cache without leaking!
        let _ = tokio::time::timeout(
            Duration::from_millis(5),
            resolver.query_ip(
                "lone-cancel.example.com",
                None,
                opt_v4,
                "dns-tag",
                false,
                Duration::from_secs(4),
            ),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            resolver.inflight_len(),
            0,
            "inflight map must be empty after background singleflight finishes"
        );
        // Subsequent query hits populated cache (still only 2 total upstream calls across both domains).
        let cached = resolver
            .query_ip(
                "lone-cancel.example.com",
                None,
                opt_v4,
                "dns-tag",
                false,
                Duration::from_secs(4),
            )
            .await
            .unwrap();
        assert_eq!(cached, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        assert_eq!(mock.calls.load(Ordering::SeqCst), 2);
    }
}
