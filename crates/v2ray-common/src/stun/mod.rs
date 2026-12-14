#![forbid(unsafe_code)]
//! Pure-Rust RFC 5389 / RFC 5780 STUN message codec and NAT mapping/filtering discovery engine.

use crate::dual_stack::AsyncPacketSocket;
use crate::error::{V2Error, V2Result};
use async_trait::async_trait;
use rand::RngCore;
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

pub const STUN_HEADER_LEN: usize = 20;
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

// STUN Message Types (RFC 5389)
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_INDICATION: u16 = 0x0011;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
pub const STUN_BINDING_ERROR_RESPONSE: u16 = 0x0111;

// STUN Attribute Types (RFC 5389 / RFC 5780)
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_CHANGE_REQUEST: u16 = 0x0003;
pub const ATTR_CHANGED_ADDRESS: u16 = 0x0005;
pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_SOFTWARE: u16 = 0x8022;
pub const ATTR_FINGERPRINT: u16 = 0x8028;
pub const ATTR_RESPONSE_ORIGIN: u16 = 0x802b;
pub const ATTR_OTHER_ADDRESS: u16 = 0x802c;

// CHANGE-REQUEST bit flags (RFC 5780 Section 7.2)
pub const CHANGE_IP_FLAG: u32 = 0x0000_0004;
pub const CHANGE_PORT_FLAG: u32 = 0x0000_0002;

const FAMILY_IPV4: u8 = 0x01;
const FAMILY_IPV6: u8 = 0x02;

/// Fast RFC 5389 demultiplexing predicate (`pion/stun.IsMessage` equivalent),
/// used to distinguish STUN packets multiplexed on a shared UDP/ICE socket.
#[inline]
pub fn is_stun_message(buf: &[u8]) -> bool {
    if buf.len() < STUN_HEADER_LEN {
        return false;
    }
    if (buf[0] & 0b1100_0000) != 0 {
        return false;
    }
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return false;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    (msg_len & 0x03) == 0 && STUN_HEADER_LEN + msg_len == buf.len()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunRawAttribute {
    pub attr_type: u16,
    pub value: Vec<u8>,
}

/// Pure-Rust RFC 5389 / RFC 5780 STUN message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunMessage {
    pub msg_type: u16,
    pub transaction_id: [u8; 12],
    pub attributes: Vec<StunRawAttribute>,
}

impl StunMessage {
    pub fn new_binding_request() -> Self {
        let mut tx_id = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut tx_id);
        Self::with_transaction_id(STUN_BINDING_REQUEST, tx_id)
    }

    pub fn new_binding_response(transaction_id: [u8; 12]) -> Self {
        Self::with_transaction_id(STUN_BINDING_RESPONSE, transaction_id)
    }

    #[inline]
    pub const fn with_transaction_id(msg_type: u16, transaction_id: [u8; 12]) -> Self {
        Self {
            msg_type,
            transaction_id,
            attributes: Vec::new(),
        }
    }

    pub fn add_attribute(&mut self, attr_type: u16, value: Vec<u8>) {
        self.attributes.push(StunRawAttribute { attr_type, value });
    }

    pub fn get_attribute(&self, attr_type: u16) -> Option<&[u8]> {
        self.attributes
            .iter()
            .find(|a| a.attr_type == attr_type)
            .map(|a| a.value.as_slice())
    }

    /// Appends `CHANGE-REQUEST` (`0x0003`) per RFC 5780 Section 7.2.
    pub fn with_change_request(mut self, change_ip: bool, change_port: bool) -> Self {
        let mut flags = 0u32;
        if change_ip {
            flags |= CHANGE_IP_FLAG;
        }
        if change_port {
            flags |= CHANGE_PORT_FLAG;
        }
        self.add_attribute(ATTR_CHANGE_REQUEST, flags.to_be_bytes().to_vec());
        self
    }

    /// Appends `XOR-MAPPED-ADDRESS` (`0x0020`) per RFC 5389 Section 15.2.
    pub fn with_xor_mapped_address(mut self, addr: SocketAddr) -> Self {
        let val = encode_xor_address(addr, &self.transaction_id);
        self.add_attribute(ATTR_XOR_MAPPED_ADDRESS, val);
        self
    }

    /// Appends plain `MAPPED-ADDRESS` (`0x0001`) per RFC 5389 Section 15.1.
    pub fn with_mapped_address(mut self, addr: SocketAddr) -> Self {
        self.add_attribute(ATTR_MAPPED_ADDRESS, encode_plain_address(addr));
        self
    }

    /// Appends `OTHER-ADDRESS` (`0x802c`) per RFC 5780 Section 7.4.
    pub fn with_other_address(mut self, addr: SocketAddr) -> Self {
        self.add_attribute(ATTR_OTHER_ADDRESS, encode_plain_address(addr));
        self
    }

    /// Appends `RESPONSE-ORIGIN` (`0x802b`) per RFC 5780 Section 7.3.
    pub fn with_response_origin(mut self, addr: SocketAddr) -> Self {
        self.add_attribute(ATTR_RESPONSE_ORIGIN, encode_plain_address(addr));
        self
    }

    pub fn with_software(mut self, software: &str) -> Self {
        self.add_attribute(ATTR_SOFTWARE, software.as_bytes().to_vec());
        self
    }

    /// Serializes the STUN message with 4-byte padded TLV attributes.
    pub fn encode(&self) -> Vec<u8> {
        let body_len: usize = self
            .attributes
            .iter()
            .map(|a| 4 + ((a.value.len() + 3) & !3))
            .sum();

        let mut out = Vec::with_capacity(STUN_HEADER_LEN + body_len);
        out.extend_from_slice(&(self.msg_type & 0x3FFF).to_be_bytes());
        out.extend_from_slice(&(body_len as u16).to_be_bytes());
        out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(&self.transaction_id);

        for attr in &self.attributes {
            out.extend_from_slice(&attr.attr_type.to_be_bytes());
            out.extend_from_slice(&(attr.value.len() as u16).to_be_bytes());
            out.extend_from_slice(&attr.value);
            let pad = (4 - (attr.value.len() & 3)) & 3;
            for _ in 0..pad {
                out.push(0);
            }
        }
        out
    }

    /// Parses a binary RFC 5389 STUN message.
    pub fn decode(buf: &[u8]) -> V2Result<Self> {
        if buf.len() < STUN_HEADER_LEN {
            return Err(V2Error::protocol(format!(
                "STUN packet too short: {} < 20",
                buf.len()
            )));
        }
        if (buf[0] & 0b1100_0000) != 0 {
            return Err(V2Error::protocol("STUN top two bits must be zero"));
        }
        let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
        let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if (msg_len & 0x03) != 0 {
            return Err(V2Error::protocol(format!(
                "STUN message length {msg_len} is not a multiple of 4"
            )));
        }
        let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if cookie != STUN_MAGIC_COOKIE {
            return Err(V2Error::protocol(format!(
                "invalid STUN magic cookie: 0x{cookie:08x}"
            )));
        }
        if buf.len() < STUN_HEADER_LEN + msg_len {
            return Err(V2Error::protocol("truncated STUN attribute body"));
        }

        let mut transaction_id = [0u8; 12];
        transaction_id.copy_from_slice(&buf[8..20]);

        let mut attributes = Vec::new();
        let end = STUN_HEADER_LEN + msg_len;
        let mut pos = STUN_HEADER_LEN;
        while pos < end {
            if pos + 4 > end {
                return Err(V2Error::protocol("truncated STUN attribute TLV header"));
            }
            let attr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let val_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
            pos += 4;
            if pos + val_len > end {
                return Err(V2Error::protocol("STUN attribute value exceeds message boundary"));
            }
            let value = buf[pos..pos + val_len].to_vec();
            let padded_advance = (val_len + 3) & !3;
            if pos + padded_advance > end {
                return Err(V2Error::protocol("STUN attribute padding exceeds message boundary"));
            }
            pos += padded_advance;
            attributes.push(StunRawAttribute { attr_type, value });
        }

        Ok(Self {
            msg_type,
            transaction_id,
            attributes,
        })
    }

    pub fn xor_mapped_address(&self) -> V2Result<Option<SocketAddr>> {
        match self.get_attribute(ATTR_XOR_MAPPED_ADDRESS) {
            Some(raw) => Ok(Some(decode_xor_address(raw, &self.transaction_id)?)),
            None => Ok(None),
        }
    }

    pub fn mapped_address(&self) -> V2Result<Option<SocketAddr>> {
        match self.get_attribute(ATTR_MAPPED_ADDRESS) {
            Some(raw) => Ok(Some(decode_plain_address(raw)?)),
            None => Ok(None),
        }
    }

    /// Returns `XOR-MAPPED-ADDRESS` if present, falling back to `MAPPED-ADDRESS`.
    pub fn effective_mapped_address(&self) -> V2Result<Option<SocketAddr>> {
        if let Some(addr) = self.xor_mapped_address()? {
            return Ok(Some(addr));
        }
        self.mapped_address()
    }

    /// Returns RFC 5780 `OTHER-ADDRESS` (`0x802c`), falling back to legacy `CHANGED-ADDRESS` (`0x0005`).
    pub fn other_address(&self) -> V2Result<Option<SocketAddr>> {
        if let Some(raw) = self.get_attribute(ATTR_OTHER_ADDRESS) {
            return Ok(Some(decode_plain_address(raw)?));
        }
        if let Some(raw) = self.get_attribute(ATTR_CHANGED_ADDRESS) {
            return Ok(Some(decode_plain_address(raw)?));
        }
        Ok(None)
    }

    pub fn response_origin(&self) -> V2Result<Option<SocketAddr>> {
        match self.get_attribute(ATTR_RESPONSE_ORIGIN) {
            Some(raw) => Ok(Some(decode_plain_address(raw)?)),
            None => Ok(None),
        }
    }

    pub fn change_request(&self) -> V2Result<Option<(bool, bool)>> {
        let Some(raw) = self.get_attribute(ATTR_CHANGE_REQUEST) else {
            return Ok(None);
        };
        if raw.len() != 4 {
            return Err(V2Error::protocol("STUN CHANGE-REQUEST attribute must be 4 bytes"));
        }
        let flags = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        Ok(Some((
            (flags & CHANGE_IP_FLAG) != 0,
            (flags & CHANGE_PORT_FLAG) != 0,
        )))
    }
}

fn encode_plain_address(addr: SocketAddr) -> Vec<u8> {
    match addr {
        SocketAddr::V4(v4) => {
            let mut out = Vec::with_capacity(8);
            out.push(0x00);
            out.push(FAMILY_IPV4);
            out.extend_from_slice(&v4.port().to_be_bytes());
            out.extend_from_slice(&v4.ip().octets());
            out
        }
        SocketAddr::V6(v6) => {
            let mut out = Vec::with_capacity(20);
            out.push(0x00);
            out.push(FAMILY_IPV6);
            out.extend_from_slice(&v6.port().to_be_bytes());
            out.extend_from_slice(&v6.ip().octets());
            out
        }
    }
}

fn decode_plain_address(raw: &[u8]) -> V2Result<SocketAddr> {
    if raw.len() < 4 {
        return Err(V2Error::protocol("STUN address attribute shorter than 4 bytes"));
    }
    let family = raw[1];
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    match family {
        FAMILY_IPV4 => {
            if raw.len() < 8 {
                return Err(V2Error::protocol("STUN IPv4 address attribute shorter than 8 bytes"));
            }
            let octets: [u8; 4] = raw[4..8].try_into().unwrap();
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        FAMILY_IPV6 => {
            if raw.len() < 20 {
                return Err(V2Error::protocol("STUN IPv6 address attribute shorter than 20 bytes"));
            }
            let octets: [u8; 16] = raw[4..20].try_into().unwrap();
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(V2Error::protocol(format!(
            "unknown STUN address family: 0x{other:02x}"
        ))),
    }
}

fn encode_xor_address(addr: SocketAddr, tx_id: &[u8; 12]) -> Vec<u8> {
    let cookie_be = STUN_MAGIC_COOKIE.to_be_bytes();
    let x_port = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);

    match addr {
        SocketAddr::V4(v4) => {
            let mut out = Vec::with_capacity(8);
            out.push(0x00);
            out.push(FAMILY_IPV4);
            out.extend_from_slice(&x_port.to_be_bytes());
            let ip = v4.ip().octets();
            for i in 0..4 {
                out.push(ip[i] ^ cookie_be[i]);
            }
            out
        }
        SocketAddr::V6(v6) => {
            let mut out = Vec::with_capacity(20);
            out.push(0x00);
            out.push(FAMILY_IPV6);
            out.extend_from_slice(&x_port.to_be_bytes());
            let ip = v6.ip().octets();
            for i in 0..4 {
                out.push(ip[i] ^ cookie_be[i]);
            }
            for i in 0..12 {
                out.push(ip[4 + i] ^ tx_id[i]);
            }
            out
        }
    }
}

fn decode_xor_address(raw: &[u8], tx_id: &[u8; 12]) -> V2Result<SocketAddr> {
    if raw.len() < 4 {
        return Err(V2Error::protocol("STUN XOR address attribute shorter than 4 bytes"));
    }
    let cookie_be = STUN_MAGIC_COOKIE.to_be_bytes();
    let family = raw[1];
    let x_port = u16::from_be_bytes([raw[2], raw[3]]);
    let port = x_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);

    match family {
        FAMILY_IPV4 => {
            if raw.len() < 8 {
                return Err(V2Error::protocol("STUN XOR IPv4 attribute shorter than 8 bytes"));
            }
            let mut octets = [0u8; 4];
            for i in 0..4 {
                octets[i] = raw[4 + i] ^ cookie_be[i];
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        FAMILY_IPV6 => {
            if raw.len() < 20 {
                return Err(V2Error::protocol("STUN XOR IPv6 attribute shorter than 20 bytes"));
            }
            let mut octets = [0u8; 16];
            for i in 0..4 {
                octets[i] = raw[4 + i] ^ cookie_be[i];
            }
            for i in 0..12 {
                octets[4 + i] = raw[8 + i] ^ tx_id[i];
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(V2Error::protocol(format!(
            "unknown STUN XOR address family: 0x{other:02x}"
        ))),
    }
}

// ============================================================================
// Filtered STUN Socket Wrapper (`common/natTraversal/stun/filteredStunConnection.go`)
// ============================================================================

pub type StunPacketTap = Arc<dyn Fn(&[u8], SocketAddr) + Send + Sync + 'static>;

/// Wraps an `AsyncPacketSocket` and non-intrusively taps incoming STUN packets via `is_stun_message`.
pub struct FilteredStunSocket<S: AsyncPacketSocket> {
    inner: S,
    on_stun: StunPacketTap,
}

impl<S: AsyncPacketSocket> FilteredStunSocket<S> {
    pub fn new(inner: S, on_stun: StunPacketTap) -> Self {
        Self { inner, on_stun }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }
}

#[async_trait]
impl<S: AsyncPacketSocket> AsyncPacketSocket for FilteredStunSocket<S> {
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.inner.send_to(buf, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (n, addr) = self.inner.recv_from(buf).await?;
        if is_stun_message(&buf[..n]) {
            (self.on_stun)(&buf[..n], addr);
        }
        Ok((n, addr))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

// ============================================================================
// RFC 5780 NAT Mapping & Filtering Behavior Classifier
// ============================================================================

/// RFC 5780 Section 4.3 / 4.4 NAT dependency behavior (`common/natTraversal/stun/natTypeTest.go:NATDependantType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NatBehavior {
    Unknown,
    /// Endpoint-Independent Mapping / Filtering (`Independent` in Go).
    EndpointIndependent,
    /// Address-Dependent Mapping / Filtering (`EndpointDependent` in Go).
    AddressDependent,
    /// Address-and-Port-Dependent Mapping / Filtering (`EndpointPortDependent` in Go).
    AddressAndPortDependent,
}

/// Classic NAT categorization derived from RFC 5780 mapping + filtering behaviors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClassicNatCategory {
    Unknown,
    OpenInternet,
    FullCone,
    RestrictedCone,
    PortRestrictedCone,
    Symmetric,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatTestReport {
    pub mapped_address: SocketAddr,
    pub other_server_address: Option<SocketAddr>,
    pub mapping_behavior: NatBehavior,
    pub filtering_behavior: NatBehavior,
    pub incorrect_response_origin: bool,
}

impl NatTestReport {
    pub fn classic_category(&self, local_addr: Option<SocketAddr>) -> ClassicNatCategory {
        if local_addr == Some(self.mapped_address)
            && self.filtering_behavior == NatBehavior::EndpointIndependent
        {
            return ClassicNatCategory::OpenInternet;
        }
        match (self.mapping_behavior, self.filtering_behavior) {
            (NatBehavior::AddressDependent | NatBehavior::AddressAndPortDependent, _) => {
                ClassicNatCategory::Symmetric
            }
            (NatBehavior::EndpointIndependent, NatBehavior::EndpointIndependent) => {
                ClassicNatCategory::FullCone
            }
            (NatBehavior::EndpointIndependent, NatBehavior::AddressDependent) => {
                ClassicNatCategory::RestrictedCone
            }
            (NatBehavior::EndpointIndependent, NatBehavior::AddressAndPortDependent) => {
                ClassicNatCategory::PortRestrictedCone
            }
            _ => ClassicNatCategory::Unknown,
        }
    }
}

/// Pure RFC 5780 Section 4.3 NAT Mapping Behavior classifier.
/// - `mapped_test1`: `XOR-MAPPED-ADDRESS` from `(primary_ip, primary_port)`
/// - `mapped_test2`: `XOR-MAPPED-ADDRESS` from `(other_ip, other_port)` (distinct IP AND port)
/// - `mapped_test3`: `XOR-MAPPED-ADDRESS` from `(other_ip, primary_port)` (same IP as Test II, different port)
pub fn classify_mapping_behavior(
    mapped_test1: SocketAddr,
    mapped_test2: Option<SocketAddr>,
    mapped_test3: Option<SocketAddr>,
) -> NatBehavior {
    let Some(m2) = mapped_test2 else {
        return NatBehavior::Unknown;
    };
    if mapped_test1 == m2 {
        return NatBehavior::EndpointIndependent;
    }
    match mapped_test3 {
        Some(m3) if m3 == m2 => NatBehavior::AddressDependent,
        Some(_) => NatBehavior::AddressAndPortDependent,
        None => NatBehavior::Unknown,
    }
}

/// Pure RFC 5780 Section 4.4 NAT Filtering Behavior classifier.
/// - `has_other_address`: whether Test I returned an RFC 5780 `OTHER-ADDRESS`
/// - `test2_change_ip_and_port_ok`: whether Test II (`CHANGE-REQUEST: IP + Port`) received a response
/// - `test3_change_port_only_ok`: whether Test III (`CHANGE-REQUEST: Port`) received a response
pub fn classify_filtering_behavior(
    has_other_address: bool,
    test2_change_ip_and_port_ok: bool,
    test3_change_port_only_ok: bool,
) -> NatBehavior {
    if !has_other_address {
        return NatBehavior::Unknown;
    }
    if test2_change_ip_and_port_ok {
        NatBehavior::EndpointIndependent
    } else if test3_change_port_only_ok {
        NatBehavior::AddressDependent
    } else {
        NatBehavior::AddressAndPortDependent
    }
}

async fn stun_transaction_parallel<S: AsyncPacketSocket>(
    socket: &S,
    dest: SocketAddr,
    timeout: Duration,
    attempts: usize,
    change_req: Option<(bool, bool)>,
) -> V2Result<Option<(StunMessage, SocketAddr)>> {
    let count = attempts.max(1);
    let mut tx_ids = HashSet::with_capacity(count);
    for _ in 0..count {
        let mut req = StunMessage::new_binding_request();
        if let Some((cip, cport)) = change_req {
            req = req.with_change_request(cip, cport);
        }
        tx_ids.insert(req.transaction_id);
        let wire = req.encode();
        socket.send_to(&wire, dest).await?;
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 1500];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        match tokio::time::timeout(deadline - now, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if !is_stun_message(&buf[..n]) {
                    continue;
                }
                if let Ok(msg) = StunMessage::decode(&buf[..n]) {
                    if tx_ids.contains(&msg.transaction_id) {
                        return Ok(Some((msg, from)));
                    }
                }
            }
            Ok(Err(e)) => return Err(V2Error::Io(e)),
            Err(_elapsed) => return Ok(None),
        }
    }
}

/// Executes RFC 5780 Section 4.3 (Mapping) & Section 4.4 (Filtering) STUN discovery on `socket`.
/// Note: Filtering probes are run BEFORE sending direct packets to `OTHER-ADDRESS` so outbound
/// mapping probes to `other_ip` do not prematurely punch a NAT filter pinhole!
pub async fn probe_nat_behavior<S: AsyncPacketSocket>(
    socket: &S,
    primary_server: SocketAddr,
    timeout: Duration,
    attempts: usize,
) -> V2Result<NatTestReport> {
    // Test I: baseline BindingRequest to primary STUN server
    let (resp1, _) = stun_transaction_parallel(socket, primary_server, timeout, attempts, None)
        .await?
        .ok_or(V2Error::Timeout)?;

    let mapped1 = resp1
        .effective_mapped_address()?
        .ok_or_else(|| V2Error::protocol("STUN response missing XOR-MAPPED-ADDRESS"))?;
    let other_opt = resp1.other_address()?;

    let Some(other_addr) = other_opt else {
        return Ok(NatTestReport {
            mapped_address: mapped1,
            other_server_address: None,
            mapping_behavior: NatBehavior::Unknown,
            filtering_behavior: NatBehavior::Unknown,
            incorrect_response_origin: false,
        });
    };

    // Filtering Test II (Change IP + Port) & Test III (Change Port only) MUST run BEFORE
    // sending direct outbound packets to `other_addr`, otherwise outbound packets create NAT pinholes!
    let filter_test2_ok = stun_transaction_parallel(
        socket,
        primary_server,
        timeout,
        attempts,
        Some((true, true)),
    )
    .await?
    .is_some();

    let filter_test3_ok = if filter_test2_ok {
        true
    } else {
        stun_transaction_parallel(
            socket,
            primary_server,
            timeout,
            attempts,
            Some((false, true)),
        )
        .await?
        .is_some()
    };

    let filtering_behavior =
        classify_filtering_behavior(true, filter_test2_ok, filter_test3_ok);

    // Mapping Test II: send BindingRequest from the SAME socket to `(other_ip, other_port)`
    if other_addr.ip() == primary_server.ip() || other_addr.port() == primary_server.port() {
        return Ok(NatTestReport {
            mapped_address: mapped1,
            other_server_address: Some(other_addr),
            mapping_behavior: NatBehavior::Unknown,
            filtering_behavior,
            incorrect_response_origin: false,
        });
    }

    let mut incorrect_response_origin = false;
    let mut mapped2 = None;
    let mut mapped3 = None;

    if let Some((resp2, from2)) =
        stun_transaction_parallel(socket, other_addr, timeout, attempts, None).await?
    {
        if from2 != other_addr {
            incorrect_response_origin = true;
        } else if let Some(ro) = resp2.response_origin()? {
            if ro != other_addr {
                incorrect_response_origin = true;
            }
        }
        mapped2 = resp2.effective_mapped_address()?;

        if !incorrect_response_origin && mapped2.is_some() && mapped2 != Some(mapped1) {
            // Mapping Test III: send BindingRequest to `(other_ip, primary_port)`
            let alt_same_port = SocketAddr::new(other_addr.ip(), primary_server.port());
            if let Some((resp3, _)) =
                stun_transaction_parallel(socket, alt_same_port, timeout, attempts, None).await?
            {
                mapped3 = resp3.effective_mapped_address()?;
            }
        }
    }

    let mapping_behavior = if incorrect_response_origin {
        NatBehavior::Unknown
    } else {
        classify_mapping_behavior(mapped1, mapped2, mapped3)
    };

    Ok(NatTestReport {
        mapped_address: mapped1,
        other_server_address: Some(other_addr),
        mapping_behavior,
        filtering_behavior,
        incorrect_response_origin,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use tokio::sync::mpsc;

    #[test]
    fn rfc5769_official_xor_mapped_address_ipv4_and_ipv6_test_vectors() {
        // RFC 5769 Section 2.2 / 2.3 official Transaction ID & Mapped Addresses
        let tx_id: [u8; 12] = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];

        // IPv4 vector: 192.0.2.1:32853 -> expected attribute bytes:
        // 00 20 00 08  00 01 a1 47  e1 12 a6 43
        let addr_v4: SocketAddr = "192.0.2.1:32853".parse().unwrap();
        let msg_v4 = StunMessage::new_binding_response(tx_id).with_xor_mapped_address(addr_v4);
        let wire_v4 = msg_v4.encode();
        assert!(is_stun_message(&wire_v4));
        assert_eq!(
            &wire_v4[20..32],
            &[0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]
        );
        let dec_v4 = StunMessage::decode(&wire_v4).unwrap();
        assert_eq!(dec_v4.xor_mapped_address().unwrap(), Some(addr_v4));

        // IPv6 vector: [2001:db8:1234:5678:11:2233:4455:6677]:32853 -> expected attribute bytes:
        // 00 20 00 14  00 02 a1 47  01 13 a9 fa a5 d3 f1 79 bc 25 f4 b5 be d2 b9 d9
        let addr_v6: SocketAddr = "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
            .parse()
            .unwrap();
        let msg_v6 = StunMessage::new_binding_response(tx_id).with_xor_mapped_address(addr_v6);
        let wire_v6 = msg_v6.encode();
        assert!(is_stun_message(&wire_v6));
        assert_eq!(
            &wire_v6[20..44],
            &[
                0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0xa1, 0x47, 0x01, 0x13, 0xa9, 0xfa, 0xa5,
                0xd3, 0xf1, 0x79, 0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9
            ]
        );
        let dec_v6 = StunMessage::decode(&wire_v6).unwrap();
        assert_eq!(dec_v6.xor_mapped_address().unwrap(), Some(addr_v6));
    }

    #[test]
    fn change_request_and_other_address_padding_roundtrip() {
        let primary_other: SocketAddr = "198.51.100.2:3479".parse().unwrap();
        let origin: SocketAddr = "198.51.100.1:3478".parse().unwrap();
        let req = StunMessage::new_binding_request()
            .with_software("v2-core") // 7 bytes -> 1 byte zero padding!
            .with_change_request(true, false)
            .with_other_address(primary_other)
            .with_response_origin(origin);

        let wire = req.encode();
        assert_eq!(wire.len() % 4, 0);
        assert!(is_stun_message(&wire));

        let parsed = StunMessage::decode(&wire).unwrap();
        assert_eq!(parsed.msg_type, STUN_BINDING_REQUEST);
        assert_eq!(parsed.change_request().unwrap(), Some((true, false)));
        assert_eq!(parsed.other_address().unwrap(), Some(primary_other));
        assert_eq!(parsed.response_origin().unwrap(), Some(origin));
    }

    /// Simulated NAT + dual-IP/dual-port RFC 5780 STUN server for deterministic testing.
    struct SimulatedNatSocket {
        local: SocketAddr,
        primary_srv: SocketAddr,
        other_srv: SocketAddr,
        sim_mapping: NatBehavior,
        sim_filtering: NatBehavior,
        outbound_pinholes: Mutex<Vec<SocketAddr>>,
        rx_tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
    }

    impl SimulatedNatSocket {
        fn new(sim_mapping: NatBehavior, sim_filtering: NatBehavior) -> Self {
            let (rx_tx, rx) = mpsc::unbounded_channel();
            Self {
                local: "10.0.0.2:50000".parse().unwrap(),
                primary_srv: "198.51.100.10:3478".parse().unwrap(),
                other_srv: "198.51.100.20:3479".parse().unwrap(),
                sim_mapping,
                sim_filtering,
                outbound_pinholes: Mutex::new(Vec::new()),
                rx_tx,
                rx: tokio::sync::Mutex::new(rx),
            }
        }

        fn external_mapped_addr(&self, target: SocketAddr) -> SocketAddr {
            let port = match self.sim_mapping {
                NatBehavior::EndpointIndependent => 60000,
                NatBehavior::AddressDependent => {
                    if target.ip() == self.primary_srv.ip() {
                        60000
                    } else {
                        60001
                    }
                }
                NatBehavior::AddressAndPortDependent => {
                    if target == self.primary_srv {
                        60000
                    } else if target == self.other_srv {
                        60001
                    } else {
                        60002
                    }
                }
                NatBehavior::Unknown => 60000,
            };
            SocketAddr::new("203.0.113.5".parse().unwrap(), port)
        }

        fn allows_inbound_from(&self, reply_src: SocketAddr) -> bool {
            let pinholes = self.outbound_pinholes.lock();
            match self.sim_filtering {
                NatBehavior::EndpointIndependent => !pinholes.is_empty(),
                NatBehavior::AddressDependent => {
                    pinholes.iter().any(|p| p.ip() == reply_src.ip())
                }
                NatBehavior::AddressAndPortDependent => pinholes.contains(&reply_src),
                NatBehavior::Unknown => false,
            }
        }
    }

    #[async_trait]
    impl AsyncPacketSocket for SimulatedNatSocket {
        async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
            {
                let mut p = self.outbound_pinholes.lock();
                if !p.contains(&target) {
                    p.push(target);
                }
            }
            let req = StunMessage::decode(buf).unwrap();
            let (cip, cport) = req.change_request().unwrap().unwrap_or((false, false));

            let reply_ip = if cip {
                if target.ip() == self.primary_srv.ip() {
                    self.other_srv.ip()
                } else {
                    self.primary_srv.ip()
                }
            } else {
                target.ip()
            };
            let reply_port = if cport {
                if target.port() == self.primary_srv.port() {
                    self.other_srv.port()
                } else {
                    self.primary_srv.port()
                }
            } else {
                target.port()
            };
            let reply_from = SocketAddr::new(reply_ip, reply_port);

            if self.allows_inbound_from(reply_from) {
                let mapped = self.external_mapped_addr(target);
                let resp = StunMessage::new_binding_response(req.transaction_id)
                    .with_xor_mapped_address(mapped)
                    .with_other_address(self.other_srv)
                    .with_response_origin(reply_from);
                let _ = self.rx_tx.send((resp.encode(), reply_from));
            }
            Ok(buf.len())
        }

        async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let mut rx = self.rx.lock().await;
            let (pkt, from) = rx
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed"))?;
            buf[..pkt.len()].copy_from_slice(&pkt);
            Ok((pkt.len(), from))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local)
        }
    }

    #[tokio::test]
    async fn rfc5780_probe_classifies_all_mapping_and_filtering_combinations() {
        let primary: SocketAddr = "198.51.100.10:3478".parse().unwrap();
        let cases = [
            (
                NatBehavior::EndpointIndependent,
                NatBehavior::EndpointIndependent,
                ClassicNatCategory::FullCone,
            ),
            (
                NatBehavior::EndpointIndependent,
                NatBehavior::AddressDependent,
                ClassicNatCategory::RestrictedCone,
            ),
            (
                NatBehavior::EndpointIndependent,
                NatBehavior::AddressAndPortDependent,
                ClassicNatCategory::PortRestrictedCone,
            ),
            (
                NatBehavior::AddressDependent,
                NatBehavior::AddressAndPortDependent,
                ClassicNatCategory::Symmetric,
            ),
            (
                NatBehavior::AddressAndPortDependent,
                NatBehavior::AddressAndPortDependent,
                ClassicNatCategory::Symmetric,
            ),
        ];

        for (exp_map, exp_filt, exp_cat) in cases {
            let sim = SimulatedNatSocket::new(exp_map, exp_filt);
            let local = sim.local_addr().ok();
            let report =
                probe_nat_behavior(&sim, primary, Duration::from_millis(25), 2)
                    .await
                    .unwrap();
            assert_eq!(report.mapping_behavior, exp_map);
            assert_eq!(report.filtering_behavior, exp_filt);
            assert_eq!(report.classic_category(local), exp_cat);
            assert!(!report.incorrect_response_origin);
        }
    }
}
