use crate::utls::{ClientHelloSpec, UtlsExtension};
use rustls::client::{
    ClientHelloCustomContext, ClientHelloCustomizer, CustomizedClientHelloMeta, KeyShareSelection,
    KeyShareSelector,
};
use rustls::crypto::SupportedKxGroup;
use sha2::{Digest, Sha256};

// ============================================================================
// Wire Extension & Protocol Constants
// ============================================================================

pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const EXT_STATUS_REQUEST: u16 = 0x0005;
pub const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
pub const EXT_EC_POINT_FORMATS: u16 = 0x000b;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
pub const EXT_ALPN: u16 = 0x0010;
pub const EXT_SCT: u16 = 0x0012;
pub const EXT_PADDING: u16 = 0x0015;
pub const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
pub const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
pub const EXT_SESSION_TICKET: u16 = 0x0023;
pub const EXT_PRE_SHARED_KEY: u16 = 0x0029;
pub const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
pub const EXT_KEY_SHARE: u16 = 0x0033;
pub const EXT_ALPS_DRAFT: u16 = 0x4469;
pub const EXT_ALPS_RFC: u16 = 0x44cd;
pub const EXT_ECH: u16 = 0xfe0d;
pub const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

const TLS_EMPTY_RENEGOTIATION_INFO_SCSV: u16 = 0x00ff;
const TLS_VERSION_1_3: u16 = 0x0304;

/// RFC 8701 GREASE codepoint table.
pub const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

/// Returns `true` if `val` is a valid RFC 8701 GREASE codepoint (`0x?a?a` with identical bytes).
pub const fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0xff)
}

/// Allowed RFC 9849 GREASE ECH outer payload lengths (matching BoringSSL / Chrome).
const ECH_GREASE_PAYLOAD_LENS: [u16; 4] = [144, 176, 208, 240];

// ============================================================================
// Firefox Dual Key Share Selector (`X25519` + `secp256r1`)
// ============================================================================

/// Selects the first two configured key-exchange groups (`[X25519, secp256r1]`)
/// matching Firefox's real TLS 1.3 ClientHello key_share list.
#[derive(Debug)]
pub struct FirefoxKeyShareSelector;

impl KeyShareSelector for FirefoxKeyShareSelector {
    fn select_key_shares(
        &self,
        hint: Option<usize>,
        supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        let mut selection = KeyShareSelection::new();
        if let Some(h) = hint {
            if h < supported.len() {
                selection.insert(h);
            }
        }
        for idx in 0..supported.len().min(2) {
            selection.insert(idx);
        }
        selection
    }
}

pub static FIREFOX_KX_SELECTOR: FirefoxKeyShareSelector = FirefoxKeyShareSelector;

// ============================================================================
// Deterministic Per-Handshake PRNG (SHA-256 CTR Mode)
// ============================================================================

/// Deterministic byte stream derived from `ctx.handshake_seed` + domain label so that
/// ClientHello #1 and HelloRetryRequest ClientHello #2 produce byte-identical GREASE values,
/// extension permutation order, and ECH GREASE payload (RFC 8446 §4.1.2).
struct HandshakePrng<'a> {
    seed: [u8; 32],
    label: &'a [u8],
    counter: u64,
    buf: [u8; 32],
    pos: usize,
}

impl<'a> HandshakePrng<'a> {
    fn new(seed: &[u8; 32], label: &'a [u8]) -> Self {
        Self {
            seed: *seed,
            label,
            counter: 0,
            buf: [0u8; 32],
            pos: 32,
        }
    }

    fn refill(&mut self) {
        let mut hasher = Sha256::new();
        hasher.update(self.seed);
        hasher.update(self.label);
        hasher.update(self.counter.to_be_bytes());
        let digest = hasher.finalize();
        self.buf.copy_from_slice(&digest);
        self.counter = self.counter.wrapping_add(1);
        self.pos = 0;
    }

    fn next_u8(&mut self) -> u8 {
        if self.pos >= self.buf.len() {
            self.refill();
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }

    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_be_bytes(bytes)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u32() as usize) % bound
    }

    fn fill_bytes(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos >= self.buf.len() {
                self.refill();
            }
            let avail = self.buf.len() - self.pos;
            let take = avail.min(out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            out = &mut out[take..];
        }
    }
}

// ============================================================================
// Panic-Free Wire ClientHello Parser
// ============================================================================

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn read_u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
}

/// Parsed view over a serialized TLS Handshake `ClientHello` (`0x01 || u24_len || body`).
#[derive(Debug, Clone)]
pub struct ParsedClientHello<'a> {
    pub legacy_version: [u8; 2],
    pub random: [u8; 32],
    pub session_id: &'a [u8],
    pub cipher_suites: Vec<u16>,
    pub compression_methods: &'a [u8],
    pub extensions: Vec<(u16, &'a [u8])>,
}

/// Parse a serialized TLS `ClientHello` handshake message (`0x01 || u24_len || ClientHelloPayload`)
/// without panicking. Returns `None` if malformed.
pub fn parse_client_hello(encoded: &[u8]) -> Option<ParsedClientHello<'_>> {
    if encoded.len() < 4 || encoded[0] != 0x01 {
        return None;
    }
    let body_len =
        ((encoded[1] as usize) << 16) | ((encoded[2] as usize) << 8) | (encoded[3] as usize);
    if body_len != encoded.len() - 4 {
        return None;
    }

    let mut cur = Cursor::new(&encoded[4..]);
    let legacy_version: [u8; 2] = cur.take(2)?.try_into().ok()?;
    let random: [u8; 32] = cur.take(32)?.try_into().ok()?;

    let sid_len = cur.read_u8()? as usize;
    if sid_len > 32 {
        return None;
    }
    let session_id = cur.take(sid_len)?;

    let cs_len = cur.read_u16()? as usize;
    if cs_len % 2 != 0 {
        return None;
    }
    let cs_bytes = cur.take(cs_len)?;
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for chunk in cs_bytes.chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }

    let comp_len = cur.read_u8()? as usize;
    let compression_methods = cur.take(comp_len)?;

    let ext_total_len = cur.read_u16()? as usize;
    if cur.remaining() != ext_total_len {
        return None;
    }
    let mut ext_cur = Cursor::new(cur.take(ext_total_len)?);
    let mut extensions = Vec::new();
    while ext_cur.remaining() > 0 {
        let ext_type = ext_cur.read_u16()?;
        let ext_len = ext_cur.read_u16()? as usize;
        let ext_data = ext_cur.take(ext_len)?;
        extensions.push((ext_type, ext_data));
    }

    Some(ParsedClientHello {
        legacy_version,
        random,
        session_id,
        cipher_suites,
        compression_methods,
        extensions,
    })
}

// ============================================================================
// Wire Extension Helpers
// ============================================================================

fn find_ext<'a>(exts: &'a [(u16, &'a [u8])], code: u16) -> Option<&'a [u8]> {
    exts.iter().find(|(ty, _)| *ty == code).map(|(_, d)| *d)
}

fn supported_versions_has_tls13(exts: &[(u16, &[u8])]) -> bool {
    if let Some(data) = find_ext(exts, EXT_SUPPORTED_VERSIONS) {
        if let Some(&list_len) = data.first() {
            let list_len = list_len as usize;
            if data.len() == 1 + list_len && list_len % 2 == 0 {
                return data[1..]
                    .chunks_exact(2)
                    .any(|c| u16::from_be_bytes([c[0], c[1]]) == TLS_VERSION_1_3);
            }
        }
    }
    find_ext(exts, EXT_KEY_SHARE).is_some()
}

fn alpn_is_active(exts: &[(u16, &[u8])]) -> bool {
    if let Some(data) = find_ext(exts, EXT_ALPN) {
        if data.len() >= 2 {
            let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
            return list_len > 0 && data.len() == 2 + list_len;
        }
    }
    false
}

/// Prepend `grease_group` to `SupportedGroups (0x000a)` wire payload `[list_len: u16][groups...]`.
fn prepend_grease_supported_groups(raw: &[u8], grease_group: u16) -> Vec<u8> {
    if raw.len() < 2 {
        return raw.to_vec();
    }
    let list_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    if raw.len() != 2 + list_len || list_len % 2 != 0 || list_len > (u16::MAX as usize) - 2 {
        return raw.to_vec();
    }
    let new_len = (list_len + 2) as u16;
    let mut out = Vec::with_capacity(2 + list_len + 2);
    out.extend_from_slice(&new_len.to_be_bytes());
    out.extend_from_slice(&grease_group.to_be_bytes());
    out.extend_from_slice(&raw[2..]);
    out
}

/// Prepend `grease_version` to `SupportedVersions (0x002b)` wire payload `[list_len: u8][vers...]`.
fn prepend_grease_supported_versions(raw: &[u8], grease_version: u16) -> Vec<u8> {
    if raw.is_empty() {
        return raw.to_vec();
    }
    let list_len = raw[0] as usize;
    if raw.len() != 1 + list_len || list_len % 2 != 0 || list_len > 252 {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(1 + list_len + 2);
    out.push((list_len + 2) as u8);
    out.extend_from_slice(&grease_version.to_be_bytes());
    out.extend_from_slice(&raw[1..]);
    out
}

/// Validate `KeyShare (0x0033)` entries `[list_len: u16]([group: u16][kex_len: u16][kex])*` and
/// prepend `[grease_group: u16][0x0001: u16][0x00: u8]` (5 bytes).
fn prepend_grease_key_share(raw: &[u8], grease_group: u16) -> Vec<u8> {
    if raw.len() < 2 {
        return raw.to_vec();
    }
    let list_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    if raw.len() != 2 + list_len || list_len > (u16::MAX as usize) - 5 {
        return raw.to_vec();
    }
    // Validate inner entry framing so we never corrupt malformed input.
    let mut cur = Cursor::new(&raw[2..]);
    while cur.remaining() > 0 {
        if cur.read_u16().is_none() {
            return raw.to_vec();
        }
        let Some(kex_len) = cur.read_u16() else {
            return raw.to_vec();
        };
        if cur.take(kex_len as usize).is_none() {
            return raw.to_vec();
        }
    }
    let new_len = (list_len + 5) as u16;
    let mut out = Vec::with_capacity(2 + 5 + list_len);
    out.extend_from_slice(&new_len.to_be_bytes());
    out.extend_from_slice(&grease_group.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.push(0x00);
    out.extend_from_slice(&raw[2..]);
    out
}

/// Encode ALPS (`0x4469` or `0x44cd`) extension payload:
/// `[list_len: u16]([len: u8][proto_bytes])*`.
fn encode_alps_payload(protos: &[String]) -> Option<Vec<u8>> {
    let mut inner = Vec::new();
    for p in protos {
        let bytes = p.as_bytes();
        if bytes.is_empty() || bytes.len() > u8::MAX as usize {
            continue;
        }
        inner.push(bytes.len() as u8);
        inner.extend_from_slice(bytes);
    }
    if inner.is_empty() || inner.len() > u16::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(2 + inner.len());
    out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    out.extend_from_slice(&inner);
    Some(out)
}

/// Build deterministic RFC 9849 GREASE ECH (`0xfe0d`) outer client payload from `handshake_seed`:
/// `[type=0x00 (outer)][kdf_id=0x0001][aead_id=0x0001][config_id: 1B][enc_len=0x0020][32B enc]`
/// `[payload_len: u16 (from {144,176,208,240})][payload bytes]`.
fn encode_grease_ech_payload(handshake_seed: &[u8; 32]) -> Vec<u8> {
    let mut prng = HandshakePrng::new(handshake_seed, b"utls-ech-grease-v1");
    let config_id = prng.next_u8();
    let mut enc = [0u8; 32];
    prng.fill_bytes(&mut enc);
    let payload_len = ECH_GREASE_PAYLOAD_LENS[(prng.next_u8() as usize) % ECH_GREASE_PAYLOAD_LENS.len()];
    let mut payload = vec![0u8; payload_len as usize];
    prng.fill_bytes(&mut payload);

    let mut out = Vec::with_capacity(1 + 2 + 2 + 1 + 2 + 32 + 2 + payload.len());
    out.push(0x00); // ECHClientHelloType::outer
    out.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    out.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
    out.push(config_id);
    out.extend_from_slice(&32u16.to_be_bytes()); // enc_len = 32 (X25519 HPKE enc)
    out.extend_from_slice(&enc);
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Pick 5 pairwise-distinct RFC 8701 GREASE values deterministically from `handshake_seed`.
fn derive_grease_values(handshake_seed: &[u8; 32]) -> [u16; 5] {
    let mut prng = HandshakePrng::new(handshake_seed, b"utls-grease-v1");
    let mut pool = GREASE_VALUES;
    for i in 0..5 {
        let j = i + prng.next_usize(pool.len() - i);
        pool.swap(i, j);
    }
    [pool[0], pool[1], pool[2], pool[3], pool[4]]
}

// ============================================================================
// `UtlsClientHelloCustomizer` (`rustls::client::ClientHelloCustomizer`)
// ============================================================================

/// Wire-level TLS `ClientHello` customizer that rewrites rustls's serialized `ClientHello`
/// before PSK binder signing and transcript hashing to match the configured browser preset's
/// GREASE, cipher suites, extensions, Chrome 106+ extension permutation, ALPS, ECH GREASE,
/// BoringSSL 512B padding, and strict `PreSharedKey`-last framing.
#[derive(Debug, Clone)]
pub struct UtlsClientHelloCustomizer {
    spec: ClientHelloSpec,
    no_sni: bool,
}

impl UtlsClientHelloCustomizer {
    pub fn new(spec: ClientHelloSpec, no_sni: bool) -> Self {
        Self { spec, no_sni }
    }

    pub fn spec(&self) -> &ClientHelloSpec {
        &self.spec
    }

    pub fn no_sni(&self) -> bool {
        self.no_sni
    }
}

impl ClientHelloCustomizer for UtlsClientHelloCustomizer {
    fn customize_client_hello(
        &self,
        encoded: &mut Vec<u8>,
        ctx: &ClientHelloCustomContext,
    ) -> CustomizedClientHelloMeta {
        let Some(parsed) = parse_client_hello(encoded) else {
            return CustomizedClientHelloMeta::default();
        };

        let mut meta = CustomizedClientHelloMeta::default();

        // 1. Deterministic per-handshake GREASE values (identical across CH1 and HRR CH2).
        let [grease_cs, grease_group, grease_version, grease_ext1, grease_ext2] =
            derive_grease_values(&ctx.handshake_seed);

        let uses_grease = self.spec.uses_grease();
        let emits_reneg_ext = self
            .spec
            .extensions
            .iter()
            .any(|e| matches!(e, UtlsExtension::RenegotiationInfo));
        let has_padding_ext = self
            .spec
            .extensions
            .iter()
            .any(|e| matches!(e, UtlsExtension::BoringSslPadding));
        let spec_has_alpn = self
            .spec
            .extensions
            .iter()
            .any(|e| matches!(e, UtlsExtension::Alpn(v) if !v.is_empty()));
        let should_permute = self.spec.permutes_extensions();

        let tls13_enabled = supported_versions_has_tls13(&parsed.extensions);
        let alpn_active = spec_has_alpn && alpn_is_active(&parsed.extensions);

        // 2. Customize cipher suites.
        let mut out_ciphers = Vec::with_capacity(parsed.cipher_suites.len() + 1);
        if uses_grease {
            out_ciphers.push(grease_cs);
        }
        for &cs in &parsed.cipher_suites {
            if emits_reneg_ext && cs == TLS_EMPTY_RENEGOTIATION_INFO_SCSV {
                continue;
            }
            out_ciphers.push(cs);
        }
        if out_ciphers.len() * 2 > u16::MAX as usize {
            return CustomizedClientHelloMeta::default();
        }

        // 3. Partition spec extensions into leading GREASE, middle, and trailing GREASE.
        let grease_count = self
            .spec
            .extensions
            .iter()
            .filter(|e| matches!(e, UtlsExtension::Grease(_)))
            .count();
        let has_lead_grease = grease_count >= 1
            && matches!(self.spec.extensions.first(), Some(UtlsExtension::Grease(_)));
        let has_tail_grease = grease_count >= 2;

        let middle_spec: Vec<&UtlsExtension> = self
            .spec
            .extensions
            .iter()
            .filter(|e| {
                !matches!(
                    e,
                    UtlsExtension::Grease(_)
                        | UtlsExtension::BoringSslPadding
                        | UtlsExtension::PreSharedKey
                )
            })
            .collect();

        // Build deterministic middle extension ordering (permuted for Chrome 106+ / Edge 106+ / Randomized).
        let mut middle_order: Vec<usize> = (0..middle_spec.len()).collect();
        if should_permute && middle_order.len() > 1 {
            let mut perm_prng = HandshakePrng::new(&ctx.handshake_seed, b"utls-permute-v1");
            for i in (1..middle_order.len()).rev() {
                let j = perm_prng.next_usize(i + 1);
                middle_order.swap(i, j);
            }
        }

        // Track emitted wire codes (prevent duplicates) and handled rustls codes.
        let mut out_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(middle_spec.len() + 6);
        let mut emitted_codes: Vec<u16> = Vec::with_capacity(middle_spec.len() + 6);
        let mut handled_rustls_codes: Vec<u16> = Vec::with_capacity(middle_spec.len() + 6);
        handled_rustls_codes.push(EXT_PRE_SHARED_KEY);
        handled_rustls_codes.push(EXT_PADDING);
        if self.no_sni {
            handled_rustls_codes.push(EXT_SERVER_NAME);
        }
        if !spec_has_alpn {
            handled_rustls_codes.push(EXT_ALPN);
        }

        let push_ext = |out: &mut Vec<(u16, Vec<u8>)>,
                        emitted: &mut Vec<u16>,
                        code: u16,
                        data: Vec<u8>| {
            if !emitted.contains(&code) && data.len() <= u16::MAX as usize {
                emitted.push(code);
                out.push((code, data));
            }
        };
        let push_meta_ext = |meta: &mut CustomizedClientHelloMeta, code: u16| {
            if !meta.extra_sent_extensions.contains(&code) {
                meta.extra_sent_extensions.push(code);
            }
        };

        // 3a. Leading GREASE extension (empty payload).
        if has_lead_grease {
            push_ext(&mut out_exts, &mut emitted_codes, grease_ext1, Vec::new());
        }

        // 3b. Middle extensions in exact preset (or permuted) order.
        for idx in middle_order {
            let ext = middle_spec[idx];
            match ext {
                UtlsExtension::ServerName => {
                    handled_rustls_codes.push(EXT_SERVER_NAME);
                    if !self.no_sni {
                        if let Some(raw) = find_ext(&parsed.extensions, EXT_SERVER_NAME) {
                            push_ext(&mut out_exts, &mut emitted_codes, EXT_SERVER_NAME, raw.to_vec());
                        }
                    }
                }
                UtlsExtension::SupportedGroups(_) => {
                    handled_rustls_codes.push(EXT_SUPPORTED_GROUPS);
                    if let Some(raw) = find_ext(&parsed.extensions, EXT_SUPPORTED_GROUPS) {
                        let data = if uses_grease {
                            prepend_grease_supported_groups(raw, grease_group)
                        } else {
                            raw.to_vec()
                        };
                        push_ext(&mut out_exts, &mut emitted_codes, EXT_SUPPORTED_GROUPS, data);
                    }
                }
                UtlsExtension::SupportedVersions(_) => {
                    handled_rustls_codes.push(EXT_SUPPORTED_VERSIONS);
                    if let Some(raw) = find_ext(&parsed.extensions, EXT_SUPPORTED_VERSIONS) {
                        let data = if uses_grease {
                            prepend_grease_supported_versions(raw, grease_version)
                        } else {
                            raw.to_vec()
                        };
                        push_ext(&mut out_exts, &mut emitted_codes, EXT_SUPPORTED_VERSIONS, data);
                    }
                }
                UtlsExtension::KeyShare(_) => {
                    handled_rustls_codes.push(EXT_KEY_SHARE);
                    if let Some(raw) = find_ext(&parsed.extensions, EXT_KEY_SHARE) {
                        // CRITICAL (RFC 8446 §4.2.8): On HRR CH2 (`ctx.is_retry == true`),
                        // MUST NOT prepend GREASE to key_share!
                        let data = if uses_grease && !ctx.is_retry {
                            prepend_grease_key_share(raw, grease_group)
                        } else {
                            raw.to_vec()
                        };
                        push_ext(&mut out_exts, &mut emitted_codes, EXT_KEY_SHARE, data);
                    }
                }
                UtlsExtension::RenegotiationInfo => {
                    handled_rustls_codes.push(EXT_RENEGOTIATION_INFO);
                    let data = find_ext(&parsed.extensions, EXT_RENEGOTIATION_INFO)
                        .map(|raw| raw.to_vec())
                        .unwrap_or_else(|| vec![0x00]);
                    push_ext(&mut out_exts, &mut emitted_codes, EXT_RENEGOTIATION_INFO, data);
                    push_meta_ext(&mut meta, EXT_RENEGOTIATION_INFO);
                }
                UtlsExtension::ExtendedMasterSecret => {
                    handled_rustls_codes.push(EXT_EXTENDED_MASTER_SECRET);
                    if let Some(raw) = find_ext(&parsed.extensions, EXT_EXTENDED_MASTER_SECRET) {
                        push_ext(
                            &mut out_exts,
                            &mut emitted_codes,
                            EXT_EXTENDED_MASTER_SECRET,
                            raw.to_vec(),
                        );
                    } else {
                        push_ext(
                            &mut out_exts,
                            &mut emitted_codes,
                            EXT_EXTENDED_MASTER_SECRET,
                            Vec::new(),
                        );
                        push_meta_ext(&mut meta, EXT_EXTENDED_MASTER_SECRET);
                    }
                }
                UtlsExtension::EcPointFormats => {
                    handled_rustls_codes.push(EXT_EC_POINT_FORMATS);
                    if let Some(raw) = find_ext(&parsed.extensions, EXT_EC_POINT_FORMATS) {
                        push_ext(
                            &mut out_exts,
                            &mut emitted_codes,
                            EXT_EC_POINT_FORMATS,
                            raw.to_vec(),
                        );
                    } else {
                        push_ext(
                            &mut out_exts,
                            &mut emitted_codes,
                            EXT_EC_POINT_FORMATS,
                            vec![0x01, 0x00],
                        );
                        push_meta_ext(&mut meta, EXT_EC_POINT_FORMATS);
                    }
                }
                UtlsExtension::SessionTicket => {
                    handled_rustls_codes.push(EXT_SESSION_TICKET);
                    let data = find_ext(&parsed.extensions, EXT_SESSION_TICKET)
                        .map(|raw| raw.to_vec())
                        .unwrap_or_default();
                    push_ext(&mut out_exts, &mut emitted_codes, EXT_SESSION_TICKET, data);
                    push_meta_ext(&mut meta, EXT_SESSION_TICKET);
                }
                UtlsExtension::SignedCertificateTimestamp => {
                    handled_rustls_codes.push(EXT_SCT);
                    let data = find_ext(&parsed.extensions, EXT_SCT)
                        .map(|raw| raw.to_vec())
                        .unwrap_or_default();
                    push_ext(&mut out_exts, &mut emitted_codes, EXT_SCT, data);
                    push_meta_ext(&mut meta, EXT_SCT);
                }
                UtlsExtension::AlpsDraft0x4469(protos) => {
                    handled_rustls_codes.push(EXT_ALPS_DRAFT);
                    if tls13_enabled && alpn_active {
                        if let Some(payload) = encode_alps_payload(protos) {
                            push_ext(&mut out_exts, &mut emitted_codes, EXT_ALPS_DRAFT, payload);
                            push_meta_ext(&mut meta, EXT_ALPS_DRAFT);
                        }
                    }
                }
                UtlsExtension::AlpsRfc0x44cd(protos) => {
                    handled_rustls_codes.push(EXT_ALPS_RFC);
                    if tls13_enabled && alpn_active {
                        if let Some(payload) = encode_alps_payload(protos) {
                            push_ext(&mut out_exts, &mut emitted_codes, EXT_ALPS_RFC, payload);
                            push_meta_ext(&mut meta, EXT_ALPS_RFC);
                        }
                    }
                }
                UtlsExtension::EncryptedClientHelloGrease => {
                    handled_rustls_codes.push(EXT_ECH);
                    if tls13_enabled {
                        let data = find_ext(&parsed.extensions, EXT_ECH)
                            .map(|raw| raw.to_vec())
                            .unwrap_or_else(|| encode_grease_ech_payload(&ctx.handshake_seed));
                        push_ext(&mut out_exts, &mut emitted_codes, EXT_ECH, data);
                        meta.emitted_grease_ech = true;
                        push_meta_ext(&mut meta, EXT_ECH);
                    }
                }
                UtlsExtension::CompressCertificate(_) => {
                    handled_rustls_codes.push(EXT_COMPRESS_CERTIFICATE);
                    if let Some(raw) = find_ext(&parsed.extensions, EXT_COMPRESS_CERTIFICATE) {
                        push_ext(
                            &mut out_exts,
                            &mut emitted_codes,
                            EXT_COMPRESS_CERTIFICATE,
                            raw.to_vec(),
                        );
                    }
                }
                UtlsExtension::Alpn(_) => {
                    handled_rustls_codes.push(EXT_ALPN);
                    if let Some(raw) = find_ext(&parsed.extensions, EXT_ALPN) {
                        push_ext(&mut out_exts, &mut emitted_codes, EXT_ALPN, raw.to_vec());
                    }
                }
                UtlsExtension::StatusRequest => {
                    handled_rustls_codes.push(EXT_STATUS_REQUEST);
                    if let Some(raw) = find_ext(&parsed.extensions, EXT_STATUS_REQUEST) {
                        push_ext(
                            &mut out_exts,
                            &mut emitted_codes,
                            EXT_STATUS_REQUEST,
                            raw.to_vec(),
                        );
                    }
                }
                UtlsExtension::SignatureAlgorithms(_) => {
                    handled_rustls_codes.push(EXT_SIGNATURE_ALGORITHMS);
                    if let Some(raw) = find_ext(&parsed.extensions, EXT_SIGNATURE_ALGORITHMS) {
                        push_ext(
                            &mut out_exts,
                            &mut emitted_codes,
                            EXT_SIGNATURE_ALGORITHMS,
                            raw.to_vec(),
                        );
                    }
                }
                UtlsExtension::PskKeyExchangeModes => {
                    handled_rustls_codes.push(EXT_PSK_KEY_EXCHANGE_MODES);
                    if let Some(raw) = find_ext(&parsed.extensions, EXT_PSK_KEY_EXCHANGE_MODES) {
                        push_ext(
                            &mut out_exts,
                            &mut emitted_codes,
                            EXT_PSK_KEY_EXCHANGE_MODES,
                            raw.to_vec(),
                        );
                    }
                }
                UtlsExtension::Grease(_)
                | UtlsExtension::BoringSslPadding
                | UtlsExtension::PreSharedKey => {}
            }
        }

        // 3c. Preserve any mandatory rustls extensions not listed in the preset
        //     (e.g., 0x002c HRR cookie, 0x002a early_data, 0x0032 sig_alg_cert, 0x000d if omitted).
        for &(code, raw) in &parsed.extensions {
            if !handled_rustls_codes.contains(&code) && !emitted_codes.contains(&code) {
                push_ext(&mut out_exts, &mut emitted_codes, code, raw.to_vec());
            }
        }

        // 3d. Trailing GREASE extension (1-byte `[0x00]` payload, distinct from grease_ext1).
        if has_tail_grease {
            push_ext(&mut out_exts, &mut emitted_codes, grease_ext2, vec![0x00]);
        }

        // 4. Extract PreSharedKey (0x0029) untouched — MUST remain strictly last!
        let psk_data = find_ext(&parsed.extensions, EXT_PRE_SHARED_KEY);
        let psk_total_len = psk_data.map_or(0, |d| 4 + d.len());

        // 5. Compute unpadded ClientHello body length (excluding 4B handshake header, INCLUDING PSK)
        //    and insert BoringSSL 512-byte padding (0x0015) right before PSK if in 256..=511.
        let fixed_header_len = 2 // legacy_version
            + 32 // random
            + 1 + parsed.session_id.len()
            + 2 + (out_ciphers.len() * 2)
            + 1 + parsed.compression_methods.len()
            + 2; // extensions_total_len field
        let exts_before_pad_len: usize = out_exts.iter().map(|(_, d)| 4 + d.len()).sum();
        let unpadded_body_len = fixed_header_len + exts_before_pad_len + psk_total_len;

        let pad_data_len: Option<usize> = if has_padding_ext && (256..=511).contains(&unpadded_body_len)
        {
            let needed = 512 - unpadded_body_len;
            Some(if needed >= 5 { needed - 4 } else { 1 })
        } else {
            None
        };
        let pad_total_len = pad_data_len.map_or(0, |n| 4 + n);

        let final_exts_len = exts_before_pad_len + pad_total_len + psk_total_len;
        let final_body_len = fixed_header_len + final_exts_len;
        if final_exts_len > u16::MAX as usize || final_body_len > 0x00ff_ffff {
            return CustomizedClientHelloMeta::default();
        }

        // 6. Serialize customized ClientHello handshake message (`0x01 || u24_len || body`).
        let mut out = Vec::with_capacity(4 + final_body_len);
        out.push(0x01); // HandshakeType::ClientHello
        out.push(((final_body_len >> 16) & 0xff) as u8);
        out.push(((final_body_len >> 8) & 0xff) as u8);
        out.push((final_body_len & 0xff) as u8);

        out.extend_from_slice(&parsed.legacy_version);
        out.extend_from_slice(&parsed.random);
        out.push(parsed.session_id.len() as u8);
        out.extend_from_slice(parsed.session_id);

        out.extend_from_slice(&((out_ciphers.len() * 2) as u16).to_be_bytes());
        for cs in out_ciphers {
            out.extend_from_slice(&cs.to_be_bytes());
        }

        out.push(parsed.compression_methods.len() as u8);
        out.extend_from_slice(parsed.compression_methods);

        out.extend_from_slice(&(final_exts_len as u16).to_be_bytes());
        for (ty, data) in out_exts {
            out.extend_from_slice(&ty.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(&data);
        }

        if let Some(pad_len) = pad_data_len {
            out.extend_from_slice(&EXT_PADDING.to_be_bytes());
            out.extend_from_slice(&(pad_len as u16).to_be_bytes());
            out.resize(out.len() + pad_len, 0u8);
        }

        if let Some(psk) = psk_data {
            out.extend_from_slice(&EXT_PRE_SHARED_KEY.to_be_bytes());
            out.extend_from_slice(&(psk.len() as u16).to_be_bytes());
            out.extend_from_slice(psk);
        }

        debug_assert_eq!(out.len(), 4 + final_body_len);
        *encoded = out;
        meta
    }
}
