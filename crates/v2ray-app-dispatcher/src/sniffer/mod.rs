use crate::cached_reader::CachedReader;
use aes::cipher::{BlockEncrypt, KeyInit as _};
use aes::Aes128;
use aes_gcm::{AeadInPlace, Aes128Gcm};
use hkdf::Hkdf;
use sha2::Sha256;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use v2ray_common::{Destination, Network};
use v2ray_core::FakeDnsEngine;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffError {
    /// Payload is too short or inconclusive; try remaining sniffers or await next chunk.
    NoClue,
    /// Protocol positively matched (e.g. valid QUIC Initial), need next packet to complete reassembly.
    NeedMoreData,
    /// Payload definitely does not belong to this protocol.
    NotMatched,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnifferScope {
    Metadata,
    Payload(Network),
    /// Compile-time fix for Go `fakednssniffer.go:93` (`network: 0` dead-code bug).
    PayloadTcpAndUdp,
}

impl SnifferScope {
    #[inline]
    pub fn matches_payload_network(self, net: Network) -> bool {
        match self {
            Self::Metadata => false,
            Self::Payload(expected) => expected == net,
            Self::PayloadTcpAndUdp => matches!(net, Network::Tcp | Network::Udp),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SniffOutcome {
    /// Effective application protocol name used for routing (`"http1"`, `"tls"`, `"quic"`, `"bittorrent"`, `"fakedns"`, `"fakedns+others"`).
    pub protocol: Arc<str>,
    /// Extracted or recovered domain name (if any).
    pub domain: Option<Arc<str>>,
    /// Protocol responsible for `domain` (e.g., `"fakedns"` in a `fakedns` + `tls` composite result).
    pub domain_protocol: Option<Arc<str>>,
    /// Underlying L7 protocol in `fakedns+others` (`SnifferIsProtoSubsetOf` parity).
    pub subset_protocol: Option<Arc<str>>,
    /// Additional session attributes extracted during sniffing (e.g. HTTP `:method`, `:path`, lowercased headers).
    pub extra_attributes: Vec<(String, String)>,
}

impl SniffOutcome {
    pub fn new(protocol: &'static str, domain: Option<Arc<str>>) -> Self {
        let proto_arc: Arc<str> = Arc::from(protocol);
        Self {
            domain_protocol: domain.as_ref().map(|_| Arc::clone(&proto_arc)),
            protocol: proto_arc,
            domain,
            subset_protocol: None,
            extra_attributes: Vec::new(),
        }
    }

    /// Combine a metadata result (`fakedns`) with a payload result (`tls`, `http1`, `quic`, `bittorrent`),
    /// preserving the FakeDNS domain while exposing the real L7 protocol to `Router` rules.
    pub fn composite(meta: Self, mut payload: Self) -> Self {
        let domain = meta.domain.or(payload.domain);
        let domain_proto = meta.domain_protocol.or(Some(meta.protocol));
        payload.domain = domain;
        payload.domain_protocol = domain_proto;
        payload
    }

    /// Evaluate whether this sniff outcome is permitted to override the connection's target destination
    /// under `SniffingConfig.destination_override` (mirrors Go `default.go:shouldOverride` + `fakedns+others` fix).
    pub fn should_override(&self, allow_list: &[String]) -> bool {
        let Some(d) = &self.domain else {
            return false;
        };
        if d.is_empty() {
            return false;
        }
        let proto_for_domain = self
            .domain_protocol
            .as_deref()
            .unwrap_or(self.protocol.as_ref());

        for raw in allow_list {
            let pat = raw.trim();
            if pat.is_empty() {
                continue;
            }
            if proto_for_domain == "fakedns+others" {
                if pat.eq_ignore_ascii_case("fakedns+others") {
                    return true;
                }
            } else if proto_for_domain.starts_with(pat) || proto_for_domain.ends_with(pat) {
                return true;
            }
            // When `fakedns+others` is configured and FakeDNS metadata hit directly (`proto_for_domain == "fakedns"`),
            // allow destination override as intended by `fakednssniffer.go:97-100`!
            if pat.eq_ignore_ascii_case("fakedns+others") && proto_for_domain == "fakedns" {
                return true;
            }
            if let Some(sub) = self.subset_protocol.as_deref() {
                if pat.starts_with(sub) || sub.starts_with(pat) {
                    return true;
                }
            }
        }
        false
    }
}

// ============================================================================
// 1. HTTP/1.x Sniffer (`HttpSniffer`)
// ============================================================================

const HTTP_METHODS: [&[u8]; 9] = [
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"CONNECT", b"PATCH", b"TRACE",
];

fn match_http_method_prefix(b: &[u8]) -> Result<&'static str, SniffError> {
    if b.is_empty() {
        return Err(SniffError::NoClue);
    }
    let mut could_be_prefix = false;
    for &m in &HTTP_METHODS {
        if b.len() > m.len() {
            if b[..m.len()].eq_ignore_ascii_case(m) && b[m.len()] == b' ' {
                // SAFETY of `from_utf8`: `HTTP_METHODS` are static ASCII literals.
                return Ok(std::str::from_utf8(m).unwrap_or("GET"));
            }
        } else if m[..b.len()].eq_ignore_ascii_case(b) {
            could_be_prefix = true;
        }
    }
    if could_be_prefix {
        Err(SniffError::NoClue)
    } else {
        Err(SniffError::NotMatched)
    }
}

fn extract_http_path(raw_target: &str) -> String {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return "/".to_owned();
    }
    // Strip scheme + authority if absolute-form (`http://example.com/foo/bar?x=1`).
    let without_scheme = if let Some(idx) = trimmed.find("://") {
        let after_scheme = &trimmed[idx + 3..];
        match after_scheme.find('/') {
            Some(slash) => &after_scheme[slash..],
            None => "/",
        }
    } else {
        trimmed
    };
    let path_only = without_scheme
        .split_once('?')
        .map_or(without_scheme, |(p, _)| p)
        .split_once('#')
        .map_or(without_scheme.split_once('?').map_or(without_scheme, |(p, _)| p), |(p, _)| p);
    if path_only.is_empty() {
        "/".to_owned()
    } else {
        path_only.to_owned()
    }
}

fn strip_host_port(raw_host: &str) -> Result<String, SniffError> {
    let h = raw_host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return Err(SniffError::NotMatched);
    }
    if let Some(rest) = h.strip_prefix('[') {
        // Bracketed IPv6 literal `[2001:db8::1]` or `[2001:db8::1]:8080`
        let Some((v6, after)) = rest.split_once(']') else {
            return Err(SniffError::NotMatched);
        };
        if !after.is_empty() && !after.starts_with(':') {
            return Err(SniffError::NotMatched);
        }
        if v6.parse::<IpAddr>().is_err() {
            return Err(SniffError::NotMatched);
        }
        return Ok(v6.to_owned());
    }
    if let Some((host_part, port_part)) = h.rsplit_once(':') {
        if !host_part.contains(':') {
            if port_part.is_empty() || port_part.parse::<u16>().is_err() {
                return Err(SniffError::NotMatched);
            }
            if host_part.is_empty() {
                return Err(SniffError::NotMatched);
            }
            return Ok(host_part.to_owned());
        }
    }
    Ok(h)
}

pub fn sniff_http(b: &[u8]) -> Result<SniffOutcome, SniffError> {
    let canonical_method = match_http_method_prefix(b)?;

    let mut headers_storage = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers_storage);

    let mut extra_attrs: Vec<(String, String)> = Vec::new();
    let mut extracted_host: Option<String> = None;
    let mut headers_complete = false;

    match req.parse(b) {
        Ok(httparse::Status::Complete(_)) => {
            headers_complete = true;
            let method = req.method.unwrap_or(canonical_method).to_ascii_uppercase();
            extra_attrs.push((":method".to_owned(), method));
            if let Some(path) = req.path {
                extra_attrs.push((":path".to_owned(), extract_http_path(path)));
            }
            for hdr in req.headers.iter() {
                let key = hdr.name.trim().to_ascii_lowercase();
                if let Ok(val_str) = std::str::from_utf8(hdr.value) {
                    let val = val_str.trim();
                    if key == "host" {
                        extracted_host = Some(strip_host_port(val)?);
                    }
                    if let Some(existing) = extra_attrs.iter_mut().find(|(k, _)| k == &key) {
                        if !existing.1.is_empty() {
                            existing.1.push_str(", ");
                        }
                        existing.1.push_str(val);
                    } else {
                        extra_attrs.push((key, val.to_owned()));
                    }
                }
            }
        }
        Ok(httparse::Status::Partial) | Err(_) => {
            // Mirror Go `common/protocol/http/sniff.go`: even before `\r\n\r\n` arrives, if the request line
            // and `Host:` header line are complete (`\n`-terminated), extract immediately!
            let mut lines = b.split(|&c| c == b'\n');
            let Some(req_line_raw) = lines.next() else {
                return Err(SniffError::NoClue);
            };
            if let Ok(req_line) = std::str::from_utf8(req_line_raw) {
                let mut parts = req_line.trim_end_matches('\r').split_whitespace();
                let m = parts.next().unwrap_or(canonical_method).to_ascii_uppercase();
                extra_attrs.push((":method".to_owned(), m));
                if let Some(target) = parts.next() {
                    extra_attrs.push((":path".to_owned(), extract_http_path(target)));
                }
            } else {
                extra_attrs.push((":method".to_owned(), canonical_method.to_owned()));
            }

            let all_lines: Vec<&[u8]> = lines.collect();
            // Only parse lines that have already been terminated by `\n` (exclude trailing partial line unless empty).
            let complete_count = if b.ends_with(b"\n") {
                all_lines.len()
            } else {
                all_lines.len().saturating_sub(1)
            };
            for &raw_line in &all_lines[..complete_count] {
                let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                if line.is_empty() {
                    headers_complete = true;
                    break;
                }
                let Some(colon) = line.iter().position(|&c| c == b':') else {
                    continue;
                };
                let Ok(k_raw) = std::str::from_utf8(&line[..colon]) else {
                    continue;
                };
                let Ok(v_raw) = std::str::from_utf8(&line[colon + 1..]) else {
                    continue;
                };
                let key = k_raw.trim().to_ascii_lowercase();
                let val = v_raw.trim();
                if key == "host" {
                    extracted_host = Some(strip_host_port(val)?);
                }
                extra_attrs.push((key, val.to_owned()));
            }
        }
    }

    let Some(host) = extracted_host.filter(|h| !h.is_empty()) else {
        return Err(if headers_complete {
            SniffError::NotMatched
        } else {
            SniffError::NoClue
        });
    };

    let mut out = SniffOutcome::new("http1", Some(Arc::from(host.as_str())));
    out.extra_attributes = extra_attrs;
    Ok(out)
}

// ============================================================================
// 2. TLS ClientHello Sniffer (`TlsSniffer`) — shared by TCP TLS & QUIC CRYPTO
// ============================================================================

/// Parse a raw TLS Handshake message (`ClientHello`, starting at HandshakeType `0x01`)
/// and extract the RFC 6066 SNI extension (`0x0000`).
pub fn read_client_hello_sni(handshake_data: &[u8]) -> Result<Arc<str>, SniffError> {
    if handshake_data.len() < 4 {
        return Err(SniffError::NoClue);
    }
    if handshake_data[0] != 0x01 {
        return Err(SniffError::NotMatched);
    }
    let hs_len = ((handshake_data[1] as usize) << 16)
        | ((handshake_data[2] as usize) << 8)
        | (handshake_data[3] as usize);
    if handshake_data.len() < 4 + hs_len {
        return Err(SniffError::NoClue);
    }

    let mut body = &handshake_data[4..4 + hs_len];
    // legacy_version (2B) + random (32B) + session_id_len (1B) = 35B minimum; plus 2B cipher + 1B comp = 38B.
    if body.len() < 38 {
        return Err(SniffError::NoClue);
    }
    let session_id_len = body[34] as usize;
    if session_id_len > 32 || body.len() < 35 + session_id_len {
        return Err(SniffError::NotMatched);
    }
    body = &body[35 + session_id_len..];

    if body.len() < 2 {
        return Err(SniffError::NoClue);
    }
    let cipher_suites_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if cipher_suites_len == 0 || (cipher_suites_len & 1) != 0 || body.len() < 2 + cipher_suites_len
    {
        return Err(SniffError::NotMatched);
    }
    body = &body[2 + cipher_suites_len..];

    if body.is_empty() {
        return Err(SniffError::NoClue);
    }
    let comp_methods_len = body[0] as usize;
    if comp_methods_len == 0 || body.len() < 1 + comp_methods_len {
        return Err(SniffError::NotMatched);
    }
    body = &body[1 + comp_methods_len..];

    if body.len() < 2 {
        return Err(SniffError::NotMatched);
    }
    let ext_total_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    body = &body[2..];
    if body.len() < ext_total_len {
        return Err(SniffError::NotMatched);
    }
    let mut exts = &body[..ext_total_len];

    while !exts.is_empty() {
        if exts.len() < 4 {
            return Err(SniffError::NotMatched);
        }
        let ext_type = u16::from_be_bytes([exts[0], exts[1]]);
        let ext_len = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        exts = &exts[4..];
        if exts.len() < ext_len {
            return Err(SniffError::NotMatched);
        }
        if ext_type == 0x0000 {
            let mut sni_list = &exts[..ext_len];
            if sni_list.len() < 2 {
                return Err(SniffError::NotMatched);
            }
            let names_len = u16::from_be_bytes([sni_list[0], sni_list[1]]) as usize;
            sni_list = &sni_list[2..];
            if sni_list.len() != names_len {
                return Err(SniffError::NotMatched);
            }
            while !sni_list.is_empty() {
                if sni_list.len() < 3 {
                    return Err(SniffError::NotMatched);
                }
                let name_type = sni_list[0];
                let name_len = u16::from_be_bytes([sni_list[1], sni_list[2]]) as usize;
                sni_list = &sni_list[3..];
                if sni_list.len() < name_len {
                    return Err(SniffError::NotMatched);
                }
                if name_type == 0x00 {
                    let raw_name = &sni_list[..name_len];
                    let server_name = std::str::from_utf8(raw_name)
                        .map_err(|_| SniffError::NotMatched)?
                        .trim();
                    // RFC 6066 §3: SNI host_name MUST NOT have a trailing dot or be empty.
                    if server_name.is_empty() || server_name.ends_with('.') {
                        return Err(SniffError::NotMatched);
                    }
                    return Ok(Arc::from(server_name.to_ascii_lowercase()));
                }
                sni_list = &sni_list[name_len..];
            }
        }
        exts = &exts[ext_len..];
    }

    Err(SniffError::NotMatched)
}

pub fn sniff_tls(b: &[u8]) -> Result<SniffOutcome, SniffError> {
    if b.is_empty() {
        return Err(SniffError::NoClue);
    }
    if b[0] != 0x16 {
        return Err(SniffError::NotMatched);
    }
    if b.len() < 5 {
        if b.len() >= 2 && b[1] != 0x03 {
            return Err(SniffError::NotMatched);
        }
        return Err(SniffError::NoClue);
    }
    if b[1] != 0x03 {
        return Err(SniffError::NotMatched);
    }
    let first_rec_len = u16::from_be_bytes([b[3], b[4]]) as usize;
    if first_rec_len == 0 {
        return Err(SniffError::NotMatched);
    }
    if b.len() >= 5 + first_rec_len {
        // Fast zero-copy single-record path.
        match read_client_hello_sni(&b[5..5 + first_rec_len]) {
            Ok(sni) => return Ok(SniffOutcome::new("tls", Some(sni))),
            Err(SniffError::NoClue) => {
                // Multi-record post-quantum ClientHello spanning multiple TLS 0x16 records.
                let mut joined = Vec::with_capacity(b.len());
                let mut cursor = b;
                while cursor.len() >= 5 && cursor[0] == 0x16 && cursor[1] == 0x03 {
                    let rlen = u16::from_be_bytes([cursor[3], cursor[4]]) as usize;
                    if cursor.len() < 5 + rlen {
                        return Err(SniffError::NoClue);
                    }
                    joined.extend_from_slice(&cursor[5..5 + rlen]);
                    cursor = &cursor[5 + rlen..];
                }
                let sni = read_client_hello_sni(&joined)?;
                return Ok(SniffOutcome::new("tls", Some(sni)));
            }
            Err(e) => return Err(e),
        }
    }
    Err(SniffError::NoClue)
}

// ============================================================================
// 3. 100% Pure-Rust Zero-Heap-Alloc RFC 9001 / RFC 9369 QUIC Initial Sniffer
// ============================================================================

/// RFC 9001 §5.2 QUIC v1 (`0x00000001`) Initial salt.
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// QUIC draft-29 (`0xff00001d`) Initial salt.
const QUIC_DRAFT29_SALT: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];

/// RFC 9369 §3.3.1 QUIC v2 (`0x6b3343cf`) Initial salt.
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

#[inline]
fn tls13_hkdf_expand_label<const L: usize>(prk: &Hkdf<Sha256>, label: &[u8]) -> [u8; L] {
    let mut info = [0u8; 32];
    info[0..2].copy_from_slice(&(L as u16).to_be_bytes());
    info[2] = (6 + label.len()) as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    info[9 + label.len()] = 0; // empty context
    let mut okm = [0u8; L];
    prk.expand(&info[..10 + label.len()], &mut okm)
        .expect("valid TLS 1.3 HKDF-Expand-Label length");
    okm
}

/// Decode an RFC 9000 §16 variable-length integer (`(value, bytes_consumed)`).
#[inline]
pub fn read_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

fn parse_long_header_bounds(
    buf: &[u8],
    is_initial: bool,
) -> Result<(std::ops::Range<usize>, usize, usize), SniffError> {
    // Bytes [0..5] already validated by caller: 1B flags + 4B version.
    let mut pos = 5usize;
    let dcid_len = *buf.get(pos).ok_or(SniffError::NotMatched)? as usize;
    pos += 1;
    let dcid_end = pos.checked_add(dcid_len).ok_or(SniffError::NotMatched)?;
    if dcid_end > buf.len() {
        return Err(SniffError::NotMatched);
    }
    let dcid_range = pos..dcid_end;
    pos = dcid_end;

    let scid_len = *buf.get(pos).ok_or(SniffError::NotMatched)? as usize;
    pos += 1;
    let scid_end = pos.checked_add(scid_len).ok_or(SniffError::NotMatched)?;
    if scid_end > buf.len() {
        return Err(SniffError::NotMatched);
    }
    pos = scid_end;

    if is_initial {
        let (token_len_u64, n) =
            read_quic_varint(buf.get(pos..).ok_or(SniffError::NotMatched)?)
                .ok_or(SniffError::NotMatched)?;
        pos = pos.checked_add(n).ok_or(SniffError::NotMatched)?;
        let token_len = usize::try_from(token_len_u64).map_err(|_| SniffError::NotMatched)?;
        pos = pos.checked_add(token_len).ok_or(SniffError::NotMatched)?;
        if pos > buf.len() {
            return Err(SniffError::NotMatched);
        }
    }

    let (pkt_len_u64, n) = read_quic_varint(buf.get(pos..).ok_or(SniffError::NotMatched)?)
        .ok_or(SniffError::NotMatched)?;
    let hdr_len = pos.checked_add(n).ok_or(SniffError::NotMatched)?;
    let pkt_len = usize::try_from(pkt_len_u64).map_err(|_| SniffError::NotMatched)?;
    Ok((dcid_range, hdr_len, pkt_len))
}

fn extract_crypto_frames(
    mut plain: &[u8],
    reassembly: &mut [u8; CachedReader::MAX_PEEK],
    assembled_end: &mut usize,
) -> Result<(), SniffError> {
    while !plain.is_empty() {
        // Skip contiguous 0x00 PADDING bytes fast.
        if plain[0] == 0x00 {
            let non_zero = plain.iter().position(|&b| b != 0x00).unwrap_or(plain.len());
            plain = &plain[non_zero..];
            if plain.is_empty() {
                break;
            }
        }
        let (frame_type, ft_len) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
        plain = &plain[ft_len..];

        match frame_type {
            0x01 => {
                // PING frame (no body)
            }
            0x02 | 0x03 => {
                // ACK frame (RFC 9000 §19.3)
                let (_, n1) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                plain = &plain[n1..];
                let (_, n2) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                plain = &plain[n2..];
                let (range_count, n3) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                plain = &plain[n3..];
                let (_, n4) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                plain = &plain[n4..];
                for _ in 0..range_count {
                    let (_, ng) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                    plain = &plain[ng..];
                    let (_, nl) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                    plain = &plain[nl..];
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let (_, ne) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                        plain = &plain[ne..];
                    }
                }
            }
            0x06 => {
                // CRYPTO frame (RFC 9000 §19.6): [Offset (varint), Length (varint), Crypto Data]
                let (off_u64, n1) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                plain = &plain[n1..];
                let (len_u64, n2) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                plain = &plain[n2..];

                let offset = usize::try_from(off_u64).map_err(|_| SniffError::NotMatched)?;
                let length = usize::try_from(len_u64).map_err(|_| SniffError::NotMatched)?;
                if plain.len() < length {
                    return Err(SniffError::NotMatched);
                }
                let end = offset.checked_add(length).ok_or(SniffError::NotMatched)?;
                if end > reassembly.len() {
                    return Err(SniffError::NotMatched);
                }
                reassembly[offset..end].copy_from_slice(&plain[..length]);
                if end > *assembled_end {
                    *assembled_end = end;
                }
                plain = &plain[length..];
            }
            0x1c => {
                // CONNECTION_CLOSE (transport, permitted in Initial per RFC 9000 §17.2.2)
                let (_, n1) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                plain = &plain[n1..];
                let (_, n2) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                plain = &plain[n2..];
                let (rlen_u64, n3) = read_quic_varint(plain).ok_or(SniffError::NotMatched)?;
                plain = &plain[n3..];
                let rlen = usize::try_from(rlen_u64).map_err(|_| SniffError::NotMatched)?;
                if plain.len() < rlen {
                    return Err(SniffError::NotMatched);
                }
                plain = &plain[rlen..];
            }
            _ => return Err(SniffError::NotMatched),
        }
    }
    Ok(())
}

/// Stack-only, zero-heap-alloc QUIC v1 (`0x00000001`), draft-29 (`0xff00001d`), and v2 (`0x6b3343cf`)
/// Initial packet decryptor and `CRYPTO` frame SNI extractor.
///
/// Enforces `pkt_len >= 20` (fixing Go's 13-byte remote DoS panic) and rolls back mutated header bytes
/// if header/AEAD verification fails so subsequent UDP sniffers receive the pristine payload!
pub fn sniff_quic_sni(
    mut packet_buf: &mut [u8],
    reassembly: &mut [u8; CachedReader::MAX_PEEK],
) -> Result<Arc<str>, SniffError> {
    if packet_buf.is_empty() {
        return Err(SniffError::NoClue);
    }

    let mut assembled_end = 0usize;
    let mut saw_valid_initial = false;

    while !packet_buf.is_empty() {
        let hdr_byte = packet_buf[0];
        if (hdr_byte & 0xc0) != 0xc0 || packet_buf.len() < 7 {
            if saw_valid_initial {
                break;
            }
            return Err(SniffError::NotMatched);
        }

        let version =
            u32::from_be_bytes([packet_buf[1], packet_buf[2], packet_buf[3], packet_buf[4]]);
        let raw_pkt_type = (hdr_byte & 0x30) >> 4;
        let (salt, label_hp, label_key, label_iv, is_initial): (
            &[u8; 20],
            &[u8],
            &[u8],
            &[u8],
            bool,
        ) = match version {
            0x0000_0001 => (
                &QUIC_V1_SALT,
                b"quic hp",
                b"quic key",
                b"quic iv",
                raw_pkt_type == 0x00,
            ),
            0xff00_001d => (
                &QUIC_DRAFT29_SALT,
                b"quic hp",
                b"quic key",
                b"quic iv",
                raw_pkt_type == 0x00,
            ),
            0x6b33_43cf => (
                &QUIC_V2_SALT,
                b"quicv2 hp",
                b"quicv2 key",
                b"quicv2 iv",
                raw_pkt_type == 0x01,
            ),
            _ => return Err(SniffError::NotMatched),
        };

        let (dcid_range, hdr_len, pkt_len) = parse_long_header_bounds(packet_buf, is_initial)?;

        let pkt_end = hdr_len
            .checked_add(pkt_len)
            .ok_or(SniffError::NotMatched)?;
        if packet_buf.len() < pkt_end {
            return Err(SniffError::NoClue);
        }

        if !is_initial {
            packet_buf = &mut packet_buf[pkt_end..];
            continue;
        }

        // CRITICAL SECURITY FIX: Header Protection samples `packet_buf[hdr_len + 4 .. hdr_len + 20]`
        // and AES-128-GCM tag is 16B. Any Initial `pkt_len < 20` is an invalid short packet!
        if pkt_len < 20 {
            return Err(SniffError::NotMatched);
        }

        // 100% stack-resident Initial key derivation.
        let (_, init_prk) = Hkdf::<Sha256>::extract(Some(salt), &packet_buf[dcid_range]);
        let client_in: [u8; 32] = tls13_hkdf_expand_label(&init_prk, b"client in");
        let client_prk = Hkdf::<Sha256>::from_prk(&client_in).expect("32-byte SHA-256 PRK");
        let hp_key: [u8; 16] = tls13_hkdf_expand_label(&client_prk, label_hp);
        let gcm_key: [u8; 16] = tls13_hkdf_expand_label(&client_prk, label_key);
        let mut nonce: [u8; 12] = tls13_hkdf_expand_label(&client_prk, label_iv);

        // Single-block AES-128 header protection mask + backup of header bytes for rollback.
        let mut sample = aes::Block::clone_from_slice(&packet_buf[hdr_len + 4..hdr_len + 20]);
        Aes128::new((&hp_key).into()).encrypt_block(&mut sample);

        let saved_b0 = packet_buf[0];
        let mut saved_pn = [0u8; 4];
        saved_pn.copy_from_slice(&packet_buf[hdr_len..hdr_len + 4]);

        packet_buf[0] ^= sample[0] & 0x0f;
        // RFC 9000 §17.2.2: Reserved bits `0x0c` MUST be 0 after header unprotection.
        if (packet_buf[0] & 0x0c) != 0 {
            packet_buf[0] = saved_b0;
            return Err(SniffError::NotMatched);
        }
        let pn_len = ((packet_buf[0] & 0x03) + 1) as usize; // 1..=4

        let mut pn: u32 = 0;
        for i in 0..pn_len {
            packet_buf[hdr_len + i] ^= sample[1 + i];
            pn = (pn << 8) | u32::from(packet_buf[hdr_len + i]);
        }
        let pn_be = pn.to_be_bytes();
        for i in 0..4 {
            nonce[8 + i] ^= pn_be[i];
        }

        let aad_len = hdr_len + pn_len;
        let tag_offset = pkt_end - 16;
        let (aad, body_and_tag) = packet_buf[..pkt_end].split_at_mut(aad_len);
        let (ciphertext, tag_slice) = body_and_tag.split_at_mut(tag_offset - aad_len);

        if Aes128Gcm::new((&gcm_key).into())
            .decrypt_in_place_detached((&nonce).into(), aad, ciphertext, (&*tag_slice).into())
            .is_err()
        {
            packet_buf[0] = saved_b0;
            packet_buf[hdr_len..hdr_len + 4].copy_from_slice(&saved_pn);
            return Err(SniffError::NotMatched);
        }

        saw_valid_initial = true;
        if assembled_end == 0 {
            reassembly.fill(0);
        }
        extract_crypto_frames(ciphertext, reassembly, &mut assembled_end)?;
        if assembled_end > 0 {
            if let Ok(sni) = read_client_hello_sni(&reassembly[..assembled_end]) {
                return Ok(sni);
            }
        }
        packet_buf = &mut packet_buf[pkt_end..];
    }

    if saw_valid_initial {
        Err(SniffError::NeedMoreData)
    } else {
        Err(SniffError::NotMatched)
    }
}

pub fn sniff_quic(
    packet_buf: &mut [u8],
    reassembly: &mut [u8; CachedReader::MAX_PEEK],
) -> Result<SniffOutcome, SniffError> {
    let sni = sniff_quic_sni(packet_buf, reassembly)?;
    Ok(SniffOutcome::new("quic", Some(sni)))
}

// ============================================================================
// 4. BitTorrent & uTP Sniffer (`BitTorrentSniffer`)
// ============================================================================

const BITTORRENT_HANDSHAKE_MAGIC: &[u8; 20] = b"\x13BitTorrent protocol";

/// Maximum uTP 32-bit microsecond circular timestamp skew window (30 minutes = 1,800,000,000 us).
/// Fixes Go `bittorrent.go:85` where 64-bit UnixMicro was subtracted by 32-bit wrapped microseconds
/// and compared against nanoseconds!
pub const MAX_UTP_TIMESTAMP_SKEW_US: u32 = 1_800_000_000;

pub fn sniff_bittorrent_tcp(b: &[u8]) -> Result<SniffOutcome, SniffError> {
    if b.is_empty() {
        return Err(SniffError::NoClue);
    }
    if b.len() < BITTORRENT_HANDSHAKE_MAGIC.len() {
        if BITTORRENT_HANDSHAKE_MAGIC.starts_with(b) {
            return Err(SniffError::NoClue);
        }
        return Err(SniffError::NotMatched);
    }
    if &b[..20] == BITTORRENT_HANDSHAKE_MAGIC {
        Ok(SniffOutcome::new("bittorrent", None))
    } else {
        Err(SniffError::NotMatched)
    }
}

fn unix_now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

pub fn sniff_utp(b: &[u8]) -> Result<SniffOutcome, SniffError> {
    sniff_utp_at(b, unix_now_micros())
}

pub fn sniff_utp_at(b: &[u8], now_unix_micros: u64) -> Result<SniffOutcome, SniffError> {
    if b.len() < 20 {
        return Err(SniffError::NoClue);
    }
    let pkt_type = (b[0] >> 4) & 0x0f;
    let ver = b[0] & 0x0f;
    if pkt_type > 4 || ver != 1 {
        return Err(SniffError::NotMatched);
    }

    let mut ext = b[1];
    // BEP 29 fixed header is 20 bytes:
    // [0]: type|ver, [1]: extension, [2..4]: conn_id, [4..8]: timestamp_microseconds,
    // [8..12]: timestamp_diff_us, [12..16]: wnd_size, [16..18]: seq_nr, [18..20]: ack_nr.
    let pkt_ts = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);

    // Validate optional BEP 29 extension linked list starting at byte 20.
    let mut pos = 20usize;
    while ext != 0 {
        if ext > 4 {
            return Err(SniffError::NotMatched);
        }
        if pos + 2 > b.len() {
            return Err(SniffError::NoClue);
        }
        let next_ext = b[pos];
        let ext_len = b[pos + 1] as usize;
        if ext_len == 0 {
            return Err(SniffError::NotMatched);
        }
        if pos + 2 + ext_len > b.len() {
            return Err(SniffError::NoClue);
        }
        pos += 2 + ext_len;
        ext = next_ext;
    }

    let now_u32 = (now_unix_micros & 0xFFFF_FFFF) as u32;
    let circular_delta = now_u32
        .wrapping_sub(pkt_ts)
        .min(pkt_ts.wrapping_sub(now_u32));
    if circular_delta > MAX_UTP_TIMESTAMP_SKEW_US {
        return Err(SniffError::NotMatched);
    }

    Ok(SniffOutcome::new("bittorrent", None))
}

// ============================================================================
// 5. `FakeDnsSniffer`, `FakeDnsThenOthers`, and Stateful `Sniffer` Pipeline
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PayloadSnifferKind {
    FakeDnsThenOthers,
    Http,
    Tls,
    Quic,
    BitTorrentTcp,
    BitTorrentUtp,
}

impl PayloadSnifferKind {
    fn scope(self) -> SnifferScope {
        match self {
            Self::FakeDnsThenOthers => SnifferScope::PayloadTcpAndUdp,
            Self::Http | Self::Tls | Self::BitTorrentTcp => SnifferScope::Payload(Network::Tcp),
            Self::Quic | Self::BitTorrentUtp => SnifferScope::Payload(Network::Udp),
        }
    }
}

pub struct Sniffer {
    fake_dns: Option<Arc<dyn FakeDnsEngine>>,
    pending_payload: Vec<PayloadSnifferKind>,
}

impl Sniffer {
    pub fn new(fake_dns: Option<Arc<dyn FakeDnsEngine>>) -> Self {
        let mut pending = Vec::with_capacity(6);
        if fake_dns.is_some() {
            pending.push(PayloadSnifferKind::FakeDnsThenOthers);
        }
        pending.extend([
            PayloadSnifferKind::Http,
            PayloadSnifferKind::Tls,
            PayloadSnifferKind::Quic,
            PayloadSnifferKind::BitTorrentTcp,
            PayloadSnifferKind::BitTorrentUtp,
        ]);
        Self {
            fake_dns,
            pending_payload: pending,
        }
    }

    /// Metadata-only sniffing stage: queries `FakeDnsEngine::get_domain_from_fake_dns` for TCP/UDP IP targets.
    pub fn sniff_metadata(&self, target: &Destination) -> Result<SniffOutcome, SniffError> {
        if !matches!(target.network, Network::Tcp | Network::Udp) {
            return Err(SniffError::NotMatched);
        }
        let Some(fake_dns) = &self.fake_dns else {
            return Err(SniffError::NotMatched);
        };
        let Some(ip) = target.address.as_ip() else {
            return Err(SniffError::NoClue);
        };
        if let Some(domain) = fake_dns.get_domain_from_fake_dns(ip) {
            if !domain.is_empty() {
                return Ok(SniffOutcome::new("fakedns", Some(domain)));
            }
        }
        Err(SniffError::NoClue)
    }

    /// Stateful payload sniffing pass over `scratch` (which may be mutated in-place by QUIC decryption
    /// and rolled back automatically if AEAD verification fails).
    pub fn sniff_payload(
        &mut self,
        target: &Destination,
        scratch: &mut [u8],
        quic_reassembly: &mut [u8; CachedReader::MAX_PEEK],
    ) -> Result<SniffOutcome, SniffError> {
        let network = target.network;
        let mut next_pending = Vec::with_capacity(self.pending_payload.len());

        let candidates = self.pending_payload.clone();
        for kind in candidates {
            if !kind.scope().matches_payload_network(network) {
                continue;
            }
            let res = match kind {
                PayloadSnifferKind::FakeDnsThenOthers => {
                    self.run_fakedns_then_others(target, scratch, quic_reassembly)
                }
                PayloadSnifferKind::Http => sniff_http(scratch),
                PayloadSnifferKind::Tls => sniff_tls(scratch),
                PayloadSnifferKind::Quic => sniff_quic(scratch, quic_reassembly),
                PayloadSnifferKind::BitTorrentTcp => sniff_bittorrent_tcp(scratch),
                PayloadSnifferKind::BitTorrentUtp => sniff_utp(scratch),
            };

            match res {
                Ok(outcome) => return Ok(outcome),
                Err(SniffError::NeedMoreData) => {
                    // Lock onto this protocol sniffer while awaiting subsequent packets (e.g. fragmented QUIC Initial).
                    self.pending_payload.clear();
                    self.pending_payload.push(kind);
                    return Err(SniffError::NeedMoreData);
                }
                Err(SniffError::NoClue) => {
                    next_pending.push(kind);
                }
                Err(SniffError::NotMatched) => {}
            }
        }

        if !next_pending.is_empty() {
            self.pending_payload = next_pending;
            Err(SniffError::NoClue)
        } else {
            self.pending_payload.clear();
            Err(SniffError::NotMatched)
        }
    }

    fn run_fakedns_then_others(
        &self,
        target: &Destination,
        scratch: &mut [u8],
        quic_reassembly: &mut [u8; CachedReader::MAX_PEEK],
    ) -> Result<SniffOutcome, SniffError> {
        let Some(fake_dns) = &self.fake_dns else {
            return Err(SniffError::NotMatched);
        };
        let Some(ip) = target.address.as_ip() else {
            return Err(SniffError::NotMatched);
        };

        // If the IP is actively mapped in FakeDNS LRU, let regular payload sniffers run so
        // `DefaultDispatcher` combines `CompositeResult(meta="fakedns", payload="tls"/"quic"/"http1")`.
        if fake_dns
            .get_domain_from_fake_dns(ip)
            .is_some_and(|d| !d.is_empty())
        {
            return Err(SniffError::NotMatched);
        }

        // If IP is NOT inside the FakeDNS CIDR pool at all, `fakedns+others` does not apply.
        if !fake_dns.is_ip_in_ip_pool(ip) {
            return Err(SniffError::NotMatched);
        }

        // Target IP IS inside FakeDNS virtual IP pool, but its LRU mapping was evicted/expired!
        // Recover the real domain from L7 payload sniffers and tag domain_protocol = `"fakedns+others"`.
        let inner_sniffers: &[PayloadSnifferKind] = match target.network {
            Network::Tcp => &[PayloadSnifferKind::Http, PayloadSnifferKind::Tls],
            Network::Udp => &[PayloadSnifferKind::Quic],
            Network::Unix => return Err(SniffError::NotMatched),
        };

        let mut saw_no_clue = false;
        for &inner in inner_sniffers {
            let res = match inner {
                PayloadSnifferKind::Http => sniff_http(scratch),
                PayloadSnifferKind::Tls => sniff_tls(scratch),
                PayloadSnifferKind::Quic => sniff_quic(scratch, quic_reassembly),
                _ => unreachable!(),
            };
            match res {
                Ok(mut inner_out) => {
                    let orig_proto = Arc::clone(&inner_out.protocol);
                    inner_out.domain_protocol = Some(Arc::from("fakedns+others"));
                    inner_out.subset_protocol = Some(orig_proto);
                    return Ok(inner_out);
                }
                Err(SniffError::NeedMoreData) => return Err(SniffError::NeedMoreData),
                Err(SniffError::NoClue) => saw_no_clue = true,
                Err(SniffError::NotMatched) => {}
            }
        }

        if saw_no_clue {
            Err(SniffError::NoClue)
        } else {
            Err(SniffError::NotMatched)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_common::Address;
    use v2ray_core::Feature;

    fn decode_hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
            .collect()
    }

    #[test]
    fn http_sniffer_extracts_host_and_starlark_attributes() {
        let req = b"POST /api/v2/items?limit=10 HTTP/1.1\r\nHost: API.Example.COM:8443\r\nX-App-Token: secret123\r\n\r\n";
        let out = sniff_http(req).expect("valid HTTP/1.1");
        assert_eq!(out.protocol.as_ref(), "http1");
        assert_eq!(out.domain.as_deref(), Some("api.example.com"));
        assert!(out
            .extra_attributes
            .contains(&(":method".to_owned(), "POST".to_owned())));
        assert!(out
            .extra_attributes
            .contains(&(":path".to_owned(), "/api/v2/items".to_owned())));
        assert!(out
            .extra_attributes
            .contains(&("x-app-token".to_owned(), "secret123".to_owned())));

        // Partial method returns NoClue, non-HTTP returns NotMatched.
        assert_eq!(sniff_http(b"GE").unwrap_err(), SniffError::NoClue);
        assert_eq!(
            sniff_http(b"\x16\x03\x01\x00\x05").unwrap_err(),
            SniffError::NotMatched
        );
    }

    fn build_tls_client_hello_handshake(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        // SNI extension (0x0000)
        let mut sni_ext = Vec::new();
        let list_len = (3 + sni_bytes.len()) as u16;
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // client_version TLS 1.2
        body.extend_from_slice(&[0xaa; 32]); // 32B random
        body.push(0); // session_id_len = 0
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len = 2
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression_methods_len = 1
        body.push(0); // null compression
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01); // ClientHello
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    #[test]
    fn tls_sniffer_extracts_sni_and_rejects_trailing_dot() {
        let hs = build_tls_client_hello_handshake(" Sub.Example.ORG ");
        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        // Partial record -> NoClue.
        assert_eq!(sniff_tls(&rec[..12]).unwrap_err(), SniffError::NoClue);

        let out = sniff_tls(&rec).expect("TLS ClientHello SNI");
        assert_eq!(out.protocol.as_ref(), "tls");
        assert_eq!(out.domain.as_deref(), Some("sub.example.org"));

        // RFC 6066 trailing dot must be rejected!
        let bad_hs = build_tls_client_hello_handshake("example.org.");
        let mut bad_rec = vec![0x16, 0x03, 0x01];
        bad_rec.extend_from_slice(&(bad_hs.len() as u16).to_be_bytes());
        bad_rec.extend_from_slice(&bad_hs);
        assert_eq!(sniff_tls(&bad_rec).unwrap_err(), SniffError::NotMatched);
    }

    #[test]
    fn quic_sniffer_official_vectors_v2_and_13_byte_malformed_dos_safety() {
        let mut reassembly = Box::new([0u8; CachedReader::MAX_PEEK]);

        // 1. Official Go `v2ray-core` QUIC v1 vector (`www.google.com`).
        let mut google_pkt = decode_hex("cd0000000108f1fb7bcc78aa5e7203a8f86400421531fe825b19541876db6c55c38890cd73149d267a084afee6087304095417a3033df6a81bbb71d8512e7a3e16df1e277cae5df3182cb214b8fe982ba3fdffbaa9ffec474547d55945f0fddbeadfb0b5243890b2fa3da45169e2bd34ec04b2e29382f48d612b28432a559757504d158e9e505407a77dd34f4b60b8d3b555ee85aacd6648686802f4de25e7216b19e54c5f78e8a5963380c742d861306db4c16e4f7fc94957aa50b9578a0b61f1e406b2ad5f0cd3cd271c4d99476409797b0c3cb3efec256118912d4b7e4fd79d9cb9016b6e5eaa4f5e57b637b217755daf8968a4092bed0ed5413f5d04904b3a61e4064f9211b2629e5b52a89c7b19f37a713e41e27743ea6dfa736dfa1bb0a4b2bc8c8dc632c6ce963493a20c550e6fdb2475213665e9a85cfc394da9cec0cf41f0c8abed3fc83be5245b2b5aa5e825d29349f721d30774ef5bf965b540f3d8d98febe20956b1fc8fa047e10e7d2f921c9c6622389e02322e80621a1cf5264e245b7276966eb02932584e3f7038bd36aa908766ad3fb98344025dec18670d6db43a1c5daac00937fce7b7c7d61ff4e6efd01a2bdee0ee183108b926393df4f3d74bbcbb015f240e7e346b7d01c41111a401225ce3b095ab4623a5836169bf9599eeca79d1d2e9b2202b5960a09211e978058d6fc0484eff3e91ce4649a5e3ba15b906d334cf66e28d9ff575406e1ae1ac2febafd72870b6f5d58fc5fb949cb1f40feb7c1d9ce5e71b");
        let out = sniff_quic(&mut google_pkt, &mut reassembly).expect("QUIC v1 www.google.com");
        assert_eq!(out.protocol.as_ref(), "quic");
        assert_eq!(out.domain.as_deref(), Some("www.google.com"));

        // 2. Corrupted GCM tag MUST restore mutated header bytes 100% cleanly!
        let mut corrupted = decode_hex("cd0000000108f1fb7bcc78aa5e7203a8f86400421531fe825b19541876db6c55c38890cd73149d267a084afee6087304095417a3033df6a81bbb71d8512e7a3e16df1e277cae5df3182cb214b8fe982ba3fdffbaa9ffec474547d55945f0fddbeadfb0b5243890b2fa3da45169e2bd34ec04b2e29382f48d612b28432a559757504d158e9e505407a77dd34f4b60b8d3b555ee85aacd6648686802f4de25e7216b19e54c5f78e8a5963380c742d861306db4c16e4f7fc94957aa50b9578a0b61f1e406b2ad5f0cd3cd271c4d99476409797b0c3cb3efec256118912d4b7e4fd79d9cb9016b6e5eaa4f5e57b637b217755daf8968a4092bed0ed5413f5d04904b3a61e4064f9211b2629e5b52a89c7b19f37a713e41e27743ea6dfa736dfa1bb0a4b2bc8c8dc632c6ce963493a20c550e6fdb2475213665e9a85cfc394da9cec0cf41f0c8abed3fc83be5245b2b5aa5e825d29349f721d30774ef5bf965b540f3d8d98febe20956b1fc8fa047e10e7d2f921c9c6622389e02322e80621a1cf5264e245b7276966eb02932584e3f7038bd36aa908766ad3fb98344025dec18670d6db43a1c5daac00937fce7b7c7d61ff4e6efd01a2bdee0ee183108b926393df4f3d74bbcbb015f240e7e346b7d01c41111a401225ce3b095ab4623a5836169bf9599eeca79d1d2e9b2202b5960a09211e978058d6fc0484eff3e91ce4649a5e3ba15b906d334cf66e28d9ff575406e1ae1ac2febafd72870b6f5d58fc5fb949cb1f40feb7c1d9ce5e71b");
        let last_idx = corrupted.len() - 1;
        corrupted[last_idx] ^= 0xff; // flip last GCM tag byte
        let snapshot_before = corrupted.clone();
        assert_eq!(
            sniff_quic(&mut corrupted, &mut reassembly).unwrap_err(),
            SniffError::NotMatched
        );
        assert_eq!(
            corrupted, snapshot_before,
            "failed GCM check must restore mutated header bytes"
        );

        // 3. CRITICAL: 13-byte malformed QUIC Initial packet (`hdr_len = 9`, `pkt_len = 4`)
        // that triggers Slice Out-of-Bounds Panic in Go `common/protocol/quic/sniff.go:154`!
        let mut malformed_13b: [u8; 13] = [
            0xc0, // Long Header + Fixed bit + Initial (0x00)
            0x00, 0x00, 0x00, 0x01, // QUIC v1
            0x00, // DCID len = 0
            0x00, // SCID len = 0
            0x00, // Token len = 0
            0x04, // Packet len = 4 (< 20!)
            0xde, 0xad, 0xbe, 0xef,
        ];
        assert_eq!(
            sniff_quic(&mut malformed_13b, &mut reassembly).unwrap_err(),
            SniffError::NotMatched
        );

        // 4. Multi-packet Chromebook fragmented ClientHello (`NeedMoreData` on pkt 1 -> `"dns.google"` on pkt 1+2).
        let mut frag1 = decode_hex("cb00000001088ca3be26059ca269000044d088950f316207d551c91c88d791557c440a19184322536d2c900034358c1b3964f2d2935337b8d044d35bf62b4eea9ceaac64121aa634c7cd28630722d169fa0f215b940d47d7996ca56f0d463dbf97a4a1b5818c5297a26fe58f5553dfb513ad589750a61682f229996555c7121c8bf48b06b68ab06427b01af485d832f9894099a20d3baadcff7b1cf07e2c059d3e7ba88d4ad35ef0ffea1fdc6ac3db271dfcca892a41ab25284936225c9bc593ce242b11b8abed4a8df902987eef0c6d90669e3606f47dd6ad05f44ba3a0cd356854261bbb1e2d8f6b83cc57cfa57eda3e5d7181b6ec418f6eeca81c259a33e4b0a913de720f2f8782764766ac9602a7f52a1082ec3da30dbefcf38c781a3e033810c4f2babf9b72adf7164159d98142181492e4468c0e10ab29013bf238e7360e09767ca49d59a9eb18f06a372bad711fefa90295f8e0839b1080570648212b321e5bd6f614bf0d3dc2817628b0c052a32820c16cb7f531c49244c48eb1429625246f9c164ae4ee1e83eaa8ff0eef1acf5a3d8ca88f1e4597db5ba5c0cb23d6100dd53da4f439ae64c4d3d43d1fbb5677f4fdc3bd2c2948dfc7e0be1a33c842033da15529cfd3cae00da68343d835db867f746854804410ba68f0dd7711b0fe55817b83f6ce1a12ad38acf2a3156f819f0dc68ea799c05583d9728f2856577811b260dba40d6c5e82c9e558c5b8f3f4599caf05ea591118e0b80ad621e0a76e4926047593a896752cb168420cb1b02d4211de5e5b7c891f319b5c0cf687e1d261a01f2acbade6bd73cd1ade0a02e240e9351384e1a6868c21a4878f39f0fa94ee1e36c5a46449241a3fe0147ff50176787eca7f3a936c901aeef56770bff74feecb985e6670d20dfd8ed17952dca5a5292213345c61db09bb5bcf5bf74565f61f9dccab51a289c3160ffe4a9b29cc76ea46778d9317a890efea2ad905f4219463a3baca3c02f5c3682634be7c2e86e366272a8263fec8e871644a79299d4aa74f1b1414b2f963cce6e059978faf813625af7869c1dec92035478c0e46dc66d938d4131aca27a59b2103b8cefa8e08aeb44b53b205b932902aea8d519faaaa12e354a6f532b4f716d7929e655dc2e98b494a99153854af5732a2659f2c21e4069896a1835ad05c5e53781cab16599cf4af47c196deeff9115c80d13f93aeb28b08023e6a1d3cf7da2a4457a9e443176bcdfef8f8de630c02bd0efdc5ddda56ad8f6b47edbda6353205e6e655f690092a48deb7f8a5254a7d778e07216cd97dfefcf740c1acd2977ef0fa17f798ea9752bae46e3aa3ec9b13f4c95c20a7839b8409000fa1f17e8dc46cc05c41bff696ee03c0371cae8638e8018ff4ebedd9f27d56443e534a72dd3d18a64790b676ddd060376759fa4a12ffc17f4be83492126ec1dc0fcd4aefef73a0b9c443ec3532b9a66b1a60daacf45e6557115edc0cc4d08758754a44beffedaa0d1265e50beed1a01752904ee3f7e706ed290b1a79071b142105b7c02e692ff318710e3ce9c3b9ec557cdecef173796417341ada414faa06b52adf645db454b56468ccf0da50a942ebc09487797cb45a085ec1e2e06fcd1f5b72eac291955a62e5aa379a374aea3a0dec3e4e0ba1dde350a94c72dbea7505922e26e99d62f751c2b301413a73fb6b20a36052151473ebecd04d0a771ec326957bc28c2020fdf6f01d9abed69b3c3e73168b404a1748b15310b167396da01c7d");
        let mut frag1_and_2 = frag1.clone();
        frag1_and_2.extend_from_slice(&decode_hex("c700000001088ca3be26059ca269000044d00a7e7a252620d0fdfb63c0c193d6a9fe6a36aa9ce1b29dfa5f11f2567850b88384a2cc682eca2e292749365b833e5f7540019cd4f3143ed078aec07990b0d6ece18310403e73e1fe2975a8f9cb05796fa6196faaba3ee12a22b63a28a624cf4f7bedd44de000dc5ea698c65664df995b7d5fade0aab1cf0ecc5afd5ecb8fb80deecae3a8c97c20171f00ac3b5dc9a9027ca9c25571c72bb32070f6e3fb583560b0da6041b72e0a9601b8ad17d3c45e9dcc059f9f4758e8c35a839a9f6f4c501cb64e32e886fc733bc51069fbe4406f04d908285974c387d5b3e5f0f674941d05993bf8bda0d5ffd8c4fb528e150ff4bf37e38bd9c6346816fe360d4a206da81e815c1f7905184b6146b33427c6e38f1179981c18b82a3544442dd997c182d956037ae8f106eaf67ba133e7f15f1550b257d431f01ba0472659c6a5c2e6ff5e4ce9e692f4ef9fb169a75df4eb13f0b20e1994f3f8687bdca300c7e749af7b7a3b6597a6b950fe378a68c77766fdabe95248ed41d37805756b7ffa9cee0898bd661f6657cbf1af9aa8c7e437d432ca854c95307e6a7dfb6504ee3f7852fb3c246d168a03810b6c3d4e3d40bdee3def579effb66563f5bac98cfa1b071cd6f33e425e016bb3514a183b72cb3a393e9e519ba60e2177c98f530835e3b6eab78cdcb8abdbc769bc07e10c8e38bea710d5de1bdb2fa8d0d9b19e8cc31d16725a696e55342c89b667497e3d7f90e48f8503d8ead2a32a1930c3b24a4a9dcf2d8ec781705dd97d7df6e26828712fe42114419d5b8346bd86c239bd02f34e55f71400cb10c1fac7d8efa1a2ab258c17ace4288c8576ab92447b648fd15f4e038ec1c81a135e3bbb6f581a994c6a4902aeb1b5588cb1b5b53c8540296d96b6d2eccd67bae9609233f36304b5186d4698b88bb3ce8b1191a62b990436cf10718fd5759cb2281ac122f49ccbef8a3206348c1a930e7fc4bb498a11d89374e1480c7b8725b5f65e8c8d6f58da17f9134abce77eb9a6fcda514e7d3ab2e3610f86945f0dca519a3844da1b3a4b0e03c80528a2f79be478d07ff26166e30294bf0e69bf07a5bbd6d879adf6d618a1ec8365023408980bf67f0525a2fdee97fccc38fe104d4f58ed15e3671dfedf684856a27fbe286adba40ff0336def93f0174e9e35d341f5de73190d330d72227db9a866b69418e17e8e19ec884c1ffe2f0ad6deec37c9d49d536d0242fab282b0cf86cc9b15341757e0d361bddcbe5cbb062b3148d7c3c62af5c5dd5922a49920f351647030f62ed16929a404aa514fcbc38e67ba4f275e02a04c486b1a8e5b5efda197fd63e6f41fdeffa652c690dd6b00ca65df3688672ead9744f7d631e42e3b42f3ed1bff51b30f89211a7467cde65eab3659af7690cf307420a5823f31999d8f63c6c6ba0296ed4a46d5df6404f8db33e7252cc6bfcf7f55fee1f1e3b0573b6c6615793ff0691b7cfd23c195f66eb333d7efb0cfb74cf159787f87ad01fc131c6763bb1117bbfb8c2e8197ffba6b8c747565b1332bdbd6553b840939c2f98aa8eb1c549491c640e012fc549852fa7a93f81e5db152c761fc7d01bce0325619965c09f6730a162e7be53af7d9ce4b5ac0f4eb487361d2ac231d4ce92e5d9a084bc7b609ccf60056ecc82cd0c06a088cfbcf7d764b3109331c42f989da82b05cfe4c134a6784e664fa67a89c0624e3cc73ccfdea3f292db28f7c7b1b109f680f6b537f135c62f764"));

        assert_eq!(
            sniff_quic(&mut frag1, &mut reassembly).unwrap_err(),
            SniffError::NeedMoreData
        );
        let assembled_out =
            sniff_quic(&mut frag1_and_2, &mut reassembly).expect("reassembled QUIC SNI");
        assert_eq!(assembled_out.domain.as_deref(), Some("dns.google"));

        // 5. Synthetic RFC 9369 QUIC v2 (`0x6b3343cf`) Initial packet roundtrip!
        let mut quic_v2_pkt = build_synthetic_quic_v2_initial("quicv2.example.net");
        let out_v2 = sniff_quic(&mut quic_v2_pkt, &mut reassembly).expect("QUIC v2 SNI");
        assert_eq!(out_v2.domain.as_deref(), Some("quicv2.example.net"));
    }

    fn build_synthetic_quic_v2_initial(sni: &str) -> Vec<u8> {
        let ch = build_tls_client_hello_handshake(sni);
        // CRYPTO frame (0x06), offset=0 (0x00), length=2B varint (0x4000 | len)
        let mut plain = Vec::new();
        plain.push(0x06);
        plain.push(0x00);
        let clen = ch.len() as u16;
        plain.extend_from_slice(&(0x4000u16 | clen).to_be_bytes());
        plain.extend_from_slice(&ch);
        while plain.len() < 32 {
            plain.push(0x00); // PADDING so HP sample offset (+4..+20) is well within ciphertext+tag
        }

        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let pn: u16 = 0x0102; // 2-byte PN (`pn_len = 2` -> flags low bits = 0x01)
        let pkt_len = (2 + plain.len() + 16) as u16;

        // QUIC v2 Initial: Long(0x80) | Fixed(0x40) | Type=0b01(0x10) | PNLen=2(0x01) = 0xd1
        let mut pkt = Vec::new();
        pkt.push(0xd1);
        pkt.extend_from_slice(&0x6b33_43cfu32.to_be_bytes());
        pkt.push(dcid.len() as u8);
        pkt.extend_from_slice(&dcid);
        pkt.push(0); // SCID len = 0
        pkt.push(0); // Token len = 0
        pkt.extend_from_slice(&(0x4000u16 | pkt_len).to_be_bytes());
        let hdr_len = pkt.len();
        pkt.extend_from_slice(&pn.to_be_bytes());
        let aad = pkt.clone();

        let (_, init_prk) = Hkdf::<Sha256>::extract(Some(&QUIC_V2_SALT), &dcid);
        let client_in: [u8; 32] = tls13_hkdf_expand_label(&init_prk, b"client in");
        let client_prk = Hkdf::<Sha256>::from_prk(&client_in).unwrap();
        let hp_key: [u8; 16] = tls13_hkdf_expand_label(&client_prk, b"quicv2 hp");
        let gcm_key: [u8; 16] = tls13_hkdf_expand_label(&client_prk, b"quicv2 key");
        let mut nonce: [u8; 12] = tls13_hkdf_expand_label(&client_prk, b"quicv2 iv");
        let pn_be = u32::from(pn).to_be_bytes();
        for i in 0..4 {
            nonce[8 + i] ^= pn_be[i];
        }

        let mut body = plain;
        let tag = Aes128Gcm::new((&gcm_key).into())
            .encrypt_in_place_detached((&nonce).into(), &aad, &mut body)
            .unwrap();
        pkt.extend_from_slice(&body);
        pkt.extend_from_slice(&tag);

        let mut sample = aes::Block::clone_from_slice(&pkt[hdr_len + 4..hdr_len + 20]);
        Aes128::new((&hp_key).into()).encrypt_block(&mut sample);
        pkt[0] ^= sample[0] & 0x0f;
        pkt[hdr_len] ^= sample[1];
        pkt[hdr_len + 1] ^= sample[2];
        pkt
    }

    #[test]
    fn bittorrent_tcp_and_utp_wrapping_timestamp_sniffer() {
        let mut bt = b"\x13BitTorrent protocol".to_vec();
        bt.extend_from_slice(&[0u8; 48]);
        assert_eq!(
            sniff_bittorrent_tcp(&bt).unwrap().protocol.as_ref(),
            "bittorrent"
        );
        assert_eq!(
            sniff_bittorrent_tcp(b"\x13BitTor").unwrap_err(),
            SniffError::NoClue
        );

        // uTP packet across 32-bit wraparound boundary: pkt_ts = 0xFFFF_FFF0, now = 0x1_0000_0020 (delta = 48 us!)
        let mut utp = [0u8; 20];
        utp[0] = (4 << 4) | 1; // ST_SYN (4), version 1
        utp[1] = 0; // no extensions
        utp[4..8].copy_from_slice(&0xFFFF_FFF0u32.to_be_bytes());
        assert_eq!(
            sniff_utp_at(&utp, 0x0001_0000_0020).unwrap().protocol.as_ref(),
            "bittorrent"
        );

        // Timestamp 35 minutes away (> 30 min skew) rejected.
        utp[4..8].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            sniff_utp_at(&utp, 2_100_000_000).unwrap_err(),
            SniffError::NotMatched
        );
    }

    struct MockFakeDns;

    impl Feature for MockFakeDns {
        fn name(&self) -> &'static str {
            "mock-fakedns"
        }
    }

    impl FakeDnsEngine for MockFakeDns {
        fn get_fake_ip_for_domain(&self, _domain: &str) -> Vec<IpAddr> {
            vec![]
        }

        fn get_fake_ip_for_domain3(&self, _domain: &str, _ipv4: bool, _ipv6: bool) -> Vec<IpAddr> {
            vec![]
        }

        fn get_domain_from_fake_dns(&self, ip: IpAddr) -> Option<Arc<str>> {
            if ip == "198.18.0.10".parse::<IpAddr>().unwrap() {
                Some(Arc::from("mapped.fakedns.test"))
            } else {
                None
            }
        }

        fn is_ip_in_ip_pool(&self, ip: IpAddr) -> bool {
            matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && v4.octets()[1] == 18)
        }
    }

    #[test]
    fn fakedns_and_fakedns_then_others_composite_sniffer() {
        let fake_engine: Arc<dyn FakeDnsEngine> = Arc::new(MockFakeDns);
        let mut reassembly = Box::new([0u8; CachedReader::MAX_PEEK]);

        // Case A: Virtual IP 198.18.0.10 IS in FakeDNS LRU -> metadata returns "fakedns",
        // payload returns "tls", CompositeResult preserves FakeDNS domain + TLS protocol!
        let mut sniffer_a = Sniffer::new(Some(Arc::clone(&fake_engine)));
        let dest_hit = Destination::tcp(Address::Ip("198.18.0.10".parse().unwrap()), 443);
        let meta_res = sniffer_a.sniff_metadata(&dest_hit).expect("fakedns hit");
        assert_eq!(meta_res.protocol.as_ref(), "fakedns");
        assert_eq!(meta_res.domain.as_deref(), Some("mapped.fakedns.test"));

        let hs = build_tls_client_hello_handshake("sni.override.test");
        let mut tls_pkt = vec![0x16, 0x03, 0x01];
        tls_pkt.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls_pkt.extend_from_slice(&hs);

        let payload_res = sniffer_a
            .sniff_payload(&dest_hit, &mut tls_pkt, &mut reassembly)
            .expect("tls hit");
        let comp = SniffOutcome::composite(meta_res, payload_res);
        assert_eq!(comp.protocol.as_ref(), "tls");
        assert_eq!(comp.domain.as_deref(), Some("mapped.fakedns.test"));
        assert!(comp.should_override(&["fakedns".to_owned()]));
        assert!(comp.should_override(&["fakedns+others".to_owned()]));

        // Case B: Virtual IP 198.18.0.99 was EVICTED from FakeDNS LRU (`get_domain_from_fake_dns == None`),
        // but `is_ip_in_ip_pool` is TRUE! `FakeDnsThenOthers` recovers SNI and matches `["fakedns+others"]`!
        let mut sniffer_b = Sniffer::new(Some(Arc::clone(&fake_engine)));
        let dest_evicted = Destination::tcp(Address::Ip("198.18.0.99".parse().unwrap()), 443);
        assert!(sniffer_b.sniff_metadata(&dest_evicted).is_err());

        let out_recovered = sniffer_b
            .sniff_payload(&dest_evicted, &mut tls_pkt, &mut reassembly)
            .expect("FakeDnsThenOthers recovered SNI");
        assert_eq!(out_recovered.domain.as_deref(), Some("sni.override.test"));
        assert!(out_recovered.should_override(&["fakedns+others".to_owned()]));
        assert!(!out_recovered.should_override(&["fakedns".to_owned()]));

        // Case C: Public non-FakeDNS IP 1.1.1.1 -> normal TLS sniffer runs and does NOT match `["fakedns+others"]`?
        // Wait: `fakedns+others` includes `+others` ONLY for FakeDNS pool IPs, whereas normal TLS sniffer has `domain_protocol == "tls"`!
        let mut sniffer_c = Sniffer::new(Some(fake_engine));
        let dest_public = Destination::tcp(Address::Ip("1.1.1.1".parse().unwrap()), 443);
        let out_public = sniffer_c
            .sniff_payload(&dest_public, &mut tls_pkt, &mut reassembly)
            .expect("normal TLS sniffer");
        assert_eq!(out_public.protocol.as_ref(), "tls");
        assert!(!out_public.should_override(&["fakedns+others".to_owned()]));
        assert!(out_public.should_override(&["tls".to_owned()]));
    }
}
