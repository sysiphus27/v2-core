use sha2::{Digest, Sha256};
use std::collections::HashMap;

use super::crypto::{NamedCurve, RecordCipher};

pub const DTLS_RECORD_HEADER_LEN: usize = 13;
pub const DTLS_HANDSHAKE_HEADER_LEN: usize = 12;

pub const DTLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const DTLS_CONTENT_ALERT: u8 = 21;
pub const DTLS_CONTENT_HANDSHAKE: u8 = 22;
pub const DTLS_CONTENT_APPLICATION_DATA: u8 = 23;

pub const DTLS_VERSION_1_2: [u8; 2] = [0xfe, 0xfd];
pub const DTLS_VERSION_1_0: [u8; 2] = [0xfe, 0xff];

pub const DTLS_HANDSHAKE_CLIENT_HELLO: u8 = 1;
pub const DTLS_HANDSHAKE_SERVER_HELLO: u8 = 2;
pub const DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST: u8 = 3;
pub const DTLS_HANDSHAKE_SERVER_KEY_EXCHANGE: u8 = 12;
pub const DTLS_HANDSHAKE_SERVER_HELLO_DONE: u8 = 14;
pub const DTLS_HANDSHAKE_CLIENT_KEY_EXCHANGE: u8 = 16;
pub const DTLS_HANDSHAKE_FINISHED: u8 = 20;

pub const EXT_SUPPORTED_GROUPS: u16 = 0x000A;
pub const EXT_EC_POINT_FORMATS: u16 = 0x000B;
pub const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
pub const EXT_RENEGOTIATION_INFO: u16 = 0xFF01;

pub const TLS_EMPTY_RENEGOTIATION_INFO_SCSV: u16 = 0x00FF;

pub const ALERT_LEVEL_WARNING: u8 = 1;
pub const ALERT_LEVEL_FATAL: u8 = 2;

pub const ALERT_CLOSE_NOTIFY: u8 = 0;
pub const ALERT_UNEXPECTED_MESSAGE: u8 = 10;
pub const ALERT_HANDSHAKE_FAILURE: u8 = 40;
pub const ALERT_ILLEGAL_PARAMETER: u8 = 47;
pub const ALERT_ACCESS_DENIED: u8 = 49;
pub const ALERT_DECODE_ERROR: u8 = 50;
pub const ALERT_PROTOCOL_VERSION: u8 = 70;
pub const ALERT_INSUFFICIENT_SECURITY: u8 = 71;
pub const ALERT_INTERNAL_ERROR: u8 = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    pub content_type: u8,
    pub version: [u8; 2],
    pub epoch: u16,
    pub seq: u64,
    pub length: u16,
}

impl RecordHeader {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < DTLS_RECORD_HEADER_LEN {
            return None;
        }
        let mut seq_buf = [0u8; 8];
        seq_buf[2..8].copy_from_slice(&raw[5..11]);
        Some(Self {
            content_type: raw[0],
            version: [raw[1], raw[2]],
            epoch: u16::from_be_bytes([raw[3], raw[4]]),
            seq: u64::from_be_bytes(seq_buf),
            length: u16::from_be_bytes([raw[11], raw[12]]),
        })
    }
}

/// Split a single UDP datagram into all coalesced DTLS records `(header, fragment)`.
pub fn split_records(datagram: &[u8]) -> Vec<(RecordHeader, &[u8])> {
    let mut records = Vec::new();
    let mut off = 0usize;
    while off + DTLS_RECORD_HEADER_LEN <= datagram.len() {
        let Some(hdr) = RecordHeader::parse(&datagram[off..]) else {
            break;
        };
        let end = off + DTLS_RECORD_HEADER_LEN + usize::from(hdr.length);
        if end > datagram.len() {
            break;
        }
        records.push((hdr, &datagram[off + DTLS_RECORD_HEADER_LEN..end]));
        off = end;
    }
    records
}

/// Build an unencrypted (epoch 0) DTLS 1.2 record.
pub fn build_plaintext_record(content_type: u8, epoch: u16, seq: u64, payload: &[u8]) -> Vec<u8> {
    let seq48 = seq & 0x0000_FFFF_FFFF_FFFF;
    let mut out = Vec::with_capacity(DTLS_RECORD_HEADER_LEN + payload.len());
    out.push(content_type);
    out.extend_from_slice(&DTLS_VERSION_1_2);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&seq48.to_be_bytes()[2..8]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Build a DTLS Alert record (plaintext at epoch 0 or encrypted at epoch >= 1).
pub fn build_alert_record(
    epoch: u16,
    seq: u64,
    cipher: Option<&RecordCipher>,
    level: u8,
    desc: u8,
) -> Vec<u8> {
    let body = [level, desc];
    if let Some(c) = cipher {
        c.seal_record(DTLS_CONTENT_ALERT, epoch, seq, &body)
    } else {
        build_plaintext_record(DTLS_CONTENT_ALERT, epoch, seq, &body)
    }
}

/// Pack consecutive DTLS records into UDP datagrams up to `mtu` bytes (coalescing flights).
pub fn coalesce_records(records: Vec<Vec<u8>>, mtu: usize) -> Vec<Vec<u8>> {
    let limit = mtu.max(128);
    let mut datagrams = Vec::new();
    let mut cur = Vec::new();
    for rec in records {
        if !cur.is_empty() && cur.len() + rec.len() > limit {
            datagrams.push(std::mem::take(&mut cur));
        }
        cur.extend_from_slice(&rec);
    }
    if !cur.is_empty() {
        datagrams.push(cur);
    }
    datagrams
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeHeader {
    pub msg_type: u8,
    pub length: u32,
    pub message_seq: u16,
    pub fragment_offset: u32,
    pub fragment_length: u32,
}

impl HandshakeHeader {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < DTLS_HANDSHAKE_HEADER_LEN {
            return None;
        }
        Some(Self {
            msg_type: raw[0],
            length: u32::from_be_bytes([0, raw[1], raw[2], raw[3]]),
            message_seq: u16::from_be_bytes([raw[4], raw[5]]),
            fragment_offset: u32::from_be_bytes([0, raw[6], raw[7], raw[8]]),
            fragment_length: u32::from_be_bytes([0, raw[9], raw[10], raw[11]]),
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.push(self.msg_type);
        out.extend_from_slice(&self.length.to_be_bytes()[1..4]);
        out.extend_from_slice(&self.message_seq.to_be_bytes());
        out.extend_from_slice(&self.fragment_offset.to_be_bytes()[1..4]);
        out.extend_from_slice(&self.fragment_length.to_be_bytes()[1..4]);
    }
}

/// Encode a complete normalized DTLS handshake message (`frag_off = 0`, `frag_len = body.len()`).
/// Used directly for the TLS 1.2 handshake transcript hash!
pub fn encode_canonical_handshake(msg_type: u8, message_seq: u16, body: &[u8]) -> Vec<u8> {
    let hdr = HandshakeHeader {
        msg_type,
        length: body.len() as u32,
        message_seq,
        fragment_offset: 0,
        fragment_length: body.len() as u32,
    };
    let mut out = Vec::with_capacity(DTLS_HANDSHAKE_HEADER_LEN + body.len());
    hdr.write_to(&mut out);
    out.extend_from_slice(body);
    out
}

/// Split a logical DTLS handshake message into 1 or more handshake fragments each having body
/// length `<= max_frag_body` (minimum 1 byte, or 1 empty fragment for 0-byte messages like SHD).
pub fn fragment_handshake_message(
    msg_type: u8,
    message_seq: u16,
    body: &[u8],
    max_frag_body: usize,
) -> Vec<Vec<u8>> {
    let chunk_cap = max_frag_body.max(1);
    if body.is_empty() {
        return vec![encode_canonical_handshake(msg_type, message_seq, &[])];
    }
    let total_len = body.len() as u32;
    let mut frags = Vec::new();
    let mut off = 0usize;
    while off < body.len() {
        let end = (off + chunk_cap).min(body.len());
        let chunk = &body[off..end];
        let hdr = HandshakeHeader {
            msg_type,
            length: total_len,
            message_seq,
            fragment_offset: off as u32,
            fragment_length: chunk.len() as u32,
        };
        let mut frag = Vec::with_capacity(DTLS_HANDSHAKE_HEADER_LEN + chunk.len());
        hdr.write_to(&mut frag);
        frag.extend_from_slice(chunk);
        frags.push(frag);
        off = end;
    }
    frags
}

/// Parse one or more DTLS handshake fragments packed inside a single Handshake record payload.
pub fn split_handshake_fragments(payload: &[u8]) -> Vec<(HandshakeHeader, &[u8])> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + DTLS_HANDSHAKE_HEADER_LEN <= payload.len() {
        let Some(hdr) = HandshakeHeader::parse(&payload[off..]) else {
            break;
        };
        let frag_len = hdr.fragment_length as usize;
        let end = off + DTLS_HANDSHAKE_HEADER_LEN + frag_len;
        if end > payload.len() {
            break;
        }
        out.push((hdr, &payload[off + DTLS_HANDSHAKE_HEADER_LEN..end]));
        off = end;
    }
    out
}

#[derive(Debug, Clone)]
pub struct AssembledHandshake {
    pub epoch: u16,
    pub msg_type: u8,
    pub message_seq: u16,
    /// Complete normalized handshake message (12B header with `frag_off=0, frag_len=len` + body).
    pub canonical: Vec<u8>,
    pub body: Vec<u8>,
}

struct PendingFragmentBuffer {
    msg_type: u8,
    total_len: usize,
    data: Vec<u8>,
    seen: Vec<bool>,
    covered: usize,
    completed: bool,
}

/// Reassembles fragmented (and unfragmented) inbound DTLS handshake messages per `(epoch, msg_seq)`.
#[derive(Default)]
pub struct FragmentReassembler {
    buffers: HashMap<(u16, u16), PendingFragmentBuffer>,
}

const MAX_HANDSHAKE_MSG_LEN: usize = 65536;

impl FragmentReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(
        &mut self,
        epoch: u16,
        hdr: HandshakeHeader,
        frag_data: &[u8],
    ) -> Option<AssembledHandshake> {
        let total_len = hdr.length as usize;
        let frag_off = hdr.fragment_offset as usize;
        let frag_len = hdr.fragment_length as usize;
        if frag_len != frag_data.len()
            || total_len > MAX_HANDSHAKE_MSG_LEN
            || frag_off > total_len
            || frag_len > total_len - frag_off
        {
            return None;
        }

        let key = (epoch, hdr.message_seq);
        let entry = self.buffers.entry(key).or_insert_with(|| PendingFragmentBuffer {
            msg_type: hdr.msg_type,
            total_len,
            data: vec![0u8; total_len],
            seen: vec![false; total_len],
            covered: 0,
            completed: false,
        });

        if entry.completed || entry.msg_type != hdr.msg_type || entry.total_len != total_len {
            return None;
        }

        for (i, &b) in frag_data.iter().enumerate() {
            let idx = frag_off + i;
            if !entry.seen[idx] {
                entry.seen[idx] = true;
                entry.data[idx] = b;
                entry.covered += 1;
            }
        }

        if entry.covered == entry.total_len {
            entry.completed = true;
            let body = entry.data.clone();
            let canonical = encode_canonical_handshake(hdr.msg_type, hdr.message_seq, &body);
            Some(AssembledHandshake {
                epoch,
                msg_type: hdr.msg_type,
                message_seq: hdr.message_seq,
                canonical,
                body,
            })
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub version: [u8; 2],
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cookie: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub compression_methods: Vec<u8>,
    pub ems: bool,
    pub renegotiation_info: bool,
    pub supported_groups: Vec<NamedCurve>,
    pub has_supported_groups: bool,
    pub ec_point_formats: Vec<u8>,
}

impl ClientHello {
    pub fn encode_body(&self) -> Vec<u8> {
        let mut ext = Vec::new();
        if self.ems {
            ext.extend_from_slice(&EXT_EXTENDED_MASTER_SECRET.to_be_bytes());
            ext.extend_from_slice(&0u16.to_be_bytes());
        }
        if self.renegotiation_info {
            ext.extend_from_slice(&EXT_RENEGOTIATION_INFO.to_be_bytes());
            ext.extend_from_slice(&1u16.to_be_bytes());
            ext.push(0x00);
        }
        if self.has_supported_groups {
            let list_len = (self.supported_groups.len() * 2) as u16;
            ext.extend_from_slice(&EXT_SUPPORTED_GROUPS.to_be_bytes());
            ext.extend_from_slice(&(list_len + 2).to_be_bytes());
            ext.extend_from_slice(&list_len.to_be_bytes());
            for g in &self.supported_groups {
                ext.extend_from_slice(&g.id().to_be_bytes());
            }
        }
        if !self.ec_point_formats.is_empty() {
            let list_len = self.ec_point_formats.len() as u8;
            ext.extend_from_slice(&EXT_EC_POINT_FORMATS.to_be_bytes());
            ext.extend_from_slice(&(u16::from(list_len) + 1).to_be_bytes());
            ext.push(list_len);
            ext.extend_from_slice(&self.ec_point_formats);
        }

        let mut out = Vec::with_capacity(
            2 + 32
                + 1
                + self.session_id.len()
                + 1
                + self.cookie.len()
                + 2
                + self.cipher_suites.len() * 2
                + 1
                + self.compression_methods.len()
                + 2
                + ext.len(),
        );
        out.extend_from_slice(&self.version);
        out.extend_from_slice(&self.random);
        out.push(self.session_id.len() as u8);
        out.extend_from_slice(&self.session_id);
        out.push(self.cookie.len() as u8);
        out.extend_from_slice(&self.cookie);
        out.extend_from_slice(&((self.cipher_suites.len() * 2) as u16).to_be_bytes());
        for &cs in &self.cipher_suites {
            out.extend_from_slice(&cs.to_be_bytes());
        }
        out.push(self.compression_methods.len() as u8);
        out.extend_from_slice(&self.compression_methods);
        out.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        out.extend_from_slice(&ext);
        out
    }

    pub fn decode_body(data: &[u8]) -> Option<Self> {
        if data.len() < 34 {
            return None;
        }
        let version = [data[0], data[1]];
        let mut random = [0u8; 32];
        random.copy_from_slice(&data[2..34]);
        let mut off = 34;

        let sid_len = usize::from(*data.get(off)?);
        off += 1;
        if off + sid_len > data.len() {
            return None;
        }
        let session_id = data[off..off + sid_len].to_vec();
        off += sid_len;

        let cookie_len = usize::from(*data.get(off)?);
        off += 1;
        if off + cookie_len > data.len() {
            return None;
        }
        let cookie = data[off..off + cookie_len].to_vec();
        off += cookie_len;

        if off + 2 > data.len() {
            return None;
        }
        let cs_bytes = usize::from(u16::from_be_bytes([data[off], data[off + 1]]));
        off += 2;
        if cs_bytes % 2 != 0 || off + cs_bytes > data.len() {
            return None;
        }
        let mut cipher_suites = Vec::with_capacity(cs_bytes / 2);
        let mut renegotiation_info = false;
        for chunk in data[off..off + cs_bytes].chunks_exact(2) {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            if id == TLS_EMPTY_RENEGOTIATION_INFO_SCSV {
                renegotiation_info = true;
            }
            cipher_suites.push(id);
        }
        off += cs_bytes;

        let comp_len = usize::from(*data.get(off)?);
        off += 1;
        if comp_len == 0 || off + comp_len > data.len() {
            return None;
        }
        let compression_methods = data[off..off + comp_len].to_vec();
        off += comp_len;

        let mut ems = false;
        let mut supported_groups = Vec::new();
        let mut has_supported_groups = false;
        let mut ec_point_formats = Vec::new();

        if off < data.len() {
            if off + 2 > data.len() {
                return None;
            }
            let ext_total = usize::from(u16::from_be_bytes([data[off], data[off + 1]]));
            off += 2;
            if off + ext_total != data.len() {
                return None;
            }
            let ext_end = off + ext_total;
            while off < ext_end {
                if off + 4 > ext_end {
                    return None;
                }
                let ext_type = u16::from_be_bytes([data[off], data[off + 1]]);
                let ext_len = usize::from(u16::from_be_bytes([data[off + 2], data[off + 3]]));
                off += 4;
                if off + ext_len > ext_end {
                    return None;
                }
                let ext_data = &data[off..off + ext_len];
                off += ext_len;

                match ext_type {
                    EXT_EXTENDED_MASTER_SECRET => {
                        if ext_len != 0 {
                            return None;
                        }
                        ems = true;
                    }
                    EXT_RENEGOTIATION_INFO => {
                        if ext_len != 1 || ext_data[0] != 0 {
                            return None;
                        }
                        renegotiation_info = true;
                    }
                    EXT_SUPPORTED_GROUPS => {
                        if ext_len < 2 {
                            return None;
                        }
                        let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                        if list_len % 2 != 0 || 2 + list_len != ext_len {
                            return None;
                        }
                        has_supported_groups = true;
                        for g in ext_data[2..].chunks_exact(2) {
                            let gid = u16::from_be_bytes([g[0], g[1]]);
                            if let Some(curve) = NamedCurve::from_u16(gid) {
                                supported_groups.push(curve);
                            }
                        }
                    }
                    EXT_EC_POINT_FORMATS => {
                        if ext_len < 1 {
                            return None;
                        }
                        let list_len = usize::from(ext_data[0]);
                        if 1 + list_len != ext_len {
                            return None;
                        }
                        ec_point_formats.extend_from_slice(&ext_data[1..]);
                    }
                    _ => {}
                }
            }
        }

        Some(Self {
            version,
            random,
            session_id,
            cookie,
            cipher_suites,
            compression_methods,
            ems,
            renegotiation_info,
            supported_groups,
            has_supported_groups,
            ec_point_formats,
        })
    }

    /// Hash of core ClientHello fields without cookie or extensions (matching `pion/dtls/v3`
    /// `clientHelloNegotiationHash` in `flight2handler.go:63-73`).
    pub fn core_negotiation_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.version);
        h.update(self.random);
        h.update([self.session_id.len() as u8]);
        h.update(&self.session_id);
        h.update([0u8]); // empty cookie
        h.update(((self.cipher_suites.len() * 2) as u16).to_be_bytes());
        for &cs in &self.cipher_suites {
            h.update(cs.to_be_bytes());
        }
        h.update([self.compression_methods.len() as u8]);
        h.update(&self.compression_methods);
        h.finalize().into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloVerifyRequest {
    pub version: [u8; 2],
    pub cookie: Vec<u8>,
}

impl HelloVerifyRequest {
    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(3 + self.cookie.len());
        out.extend_from_slice(&self.version);
        out.push(self.cookie.len() as u8);
        out.extend_from_slice(&self.cookie);
        out
    }

    pub fn decode_body(data: &[u8]) -> Option<Self> {
        if data.len() < 3 {
            return None;
        }
        let version = [data[0], data[1]];
        let cookie_len = usize::from(data[2]);
        if data.len() < 3 + cookie_len {
            return None;
        }
        Some(Self {
            version,
            cookie: data[3..3 + cookie_len].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub version: [u8; 2],
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suite: u16,
    pub compression_method: u8,
    pub ems: bool,
    pub renegotiation_info: bool,
    pub ec_point_formats: Vec<u8>,
}

impl ServerHello {
    pub fn encode_body(&self) -> Vec<u8> {
        let mut ext = Vec::new();
        if self.ems {
            ext.extend_from_slice(&EXT_EXTENDED_MASTER_SECRET.to_be_bytes());
            ext.extend_from_slice(&0u16.to_be_bytes());
        }
        if self.renegotiation_info {
            ext.extend_from_slice(&EXT_RENEGOTIATION_INFO.to_be_bytes());
            ext.extend_from_slice(&1u16.to_be_bytes());
            ext.push(0x00);
        }
        if !self.ec_point_formats.is_empty() {
            let list_len = self.ec_point_formats.len() as u8;
            ext.extend_from_slice(&EXT_EC_POINT_FORMATS.to_be_bytes());
            ext.extend_from_slice(&(u16::from(list_len) + 1).to_be_bytes());
            ext.push(list_len);
            ext.extend_from_slice(&self.ec_point_formats);
        }

        let mut out = Vec::with_capacity(
            2 + 32 + 1 + self.session_id.len() + 2 + 1 + if ext.is_empty() { 0 } else { 2 + ext.len() },
        );
        out.extend_from_slice(&self.version);
        out.extend_from_slice(&self.random);
        out.push(self.session_id.len() as u8);
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&self.cipher_suite.to_be_bytes());
        out.push(self.compression_method);
        if !ext.is_empty() {
            out.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            out.extend_from_slice(&ext);
        }
        out
    }

    pub fn decode_body(data: &[u8]) -> Option<Self> {
        if data.len() < 34 {
            return None;
        }
        let version = [data[0], data[1]];
        let mut random = [0u8; 32];
        random.copy_from_slice(&data[2..34]);
        let mut off = 34;

        let sid_len = usize::from(*data.get(off)?);
        off += 1;
        if off + sid_len + 3 > data.len() {
            return None;
        }
        let session_id = data[off..off + sid_len].to_vec();
        off += sid_len;

        let cipher_suite = u16::from_be_bytes([data[off], data[off + 1]]);
        off += 2;
        let compression_method = data[off];
        off += 1;

        let mut ems = false;
        let mut renegotiation_info = false;
        let mut ec_point_formats = Vec::new();

        if off < data.len() {
            if off + 2 > data.len() {
                return None;
            }
            let ext_total = usize::from(u16::from_be_bytes([data[off], data[off + 1]]));
            off += 2;
            if off + ext_total != data.len() {
                return None;
            }
            let ext_end = off + ext_total;
            while off < ext_end {
                if off + 4 > ext_end {
                    return None;
                }
                let ext_type = u16::from_be_bytes([data[off], data[off + 1]]);
                let ext_len = usize::from(u16::from_be_bytes([data[off + 2], data[off + 3]]));
                off += 4;
                if off + ext_len > ext_end {
                    return None;
                }
                let ext_data = &data[off..off + ext_len];
                off += ext_len;

                match ext_type {
                    EXT_EXTENDED_MASTER_SECRET => {
                        if ext_len != 0 {
                            return None;
                        }
                        ems = true;
                    }
                    EXT_RENEGOTIATION_INFO => {
                        if ext_len != 1 || ext_data[0] != 0 {
                            return None;
                        }
                        renegotiation_info = true;
                    }
                    EXT_EC_POINT_FORMATS => {
                        if ext_len < 1 {
                            return None;
                        }
                        let list_len = usize::from(ext_data[0]);
                        if 1 + list_len != ext_len {
                            return None;
                        }
                        ec_point_formats.extend_from_slice(&ext_data[1..]);
                    }
                    _ => {}
                }
            }
        }

        Some(Self {
            version,
            random,
            session_id,
            cipher_suite,
            compression_method,
            ems,
            renegotiation_info,
            ec_point_formats,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerKeyExchange {
    pub identity_hint: Vec<u8>,
    pub ecdhe: Option<(NamedCurve, Vec<u8>)>,
}

impl ServerKeyExchange {
    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            2 + self.identity_hint.len()
                + self.ecdhe.as_ref().map_or(0, |(_, pk)| 4 + pk.len()),
        );
        out.extend_from_slice(&(self.identity_hint.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.identity_hint);
        if let Some((curve, pk)) = &self.ecdhe {
            out.push(0x03); // named_curve
            out.extend_from_slice(&curve.id().to_be_bytes());
            out.push(pk.len() as u8);
            out.extend_from_slice(pk);
        }
        out
    }

    pub fn decode_body(data: &[u8], is_ecdhe: bool) -> Option<Self> {
        if data.len() < 2 {
            return None;
        }
        let hint_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
        if 2 + hint_len > data.len() {
            return None;
        }
        let identity_hint = data[2..2 + hint_len].to_vec();
        let rest = &data[2 + hint_len..];

        if !is_ecdhe {
            if !rest.is_empty() {
                return None;
            }
            return Some(Self {
                identity_hint,
                ecdhe: None,
            });
        }

        if rest.len() < 4 || rest[0] != 0x03 {
            return None;
        }
        let curve = NamedCurve::from_u16(u16::from_be_bytes([rest[1], rest[2]]))?;
        let pk_len = usize::from(rest[3]);
        if 4 + pk_len != rest.len() {
            return None;
        }
        let pubkey = rest[4..4 + pk_len].to_vec();
        Some(Self {
            identity_hint,
            ecdhe: Some((curve, pubkey)),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientKeyExchange {
    pub psk_identity: Vec<u8>,
    pub ecdhe_pubkey: Option<Vec<u8>>,
}

impl ClientKeyExchange {
    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            2 + self.psk_identity.len() + self.ecdhe_pubkey.as_ref().map_or(0, |p| 1 + p.len()),
        );
        out.extend_from_slice(&(self.psk_identity.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.psk_identity);
        if let Some(pk) = &self.ecdhe_pubkey {
            out.push(pk.len() as u8);
            out.extend_from_slice(pk);
        }
        out
    }

    pub fn decode_body(data: &[u8], is_ecdhe: bool) -> Option<Self> {
        if data.len() < 2 {
            return None;
        }
        let id_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
        if 2 + id_len > data.len() {
            return None;
        }
        let psk_identity = data[2..2 + id_len].to_vec();
        let rest = &data[2 + id_len..];

        if !is_ecdhe {
            if !rest.is_empty() {
                return None;
            }
            return Some(Self {
                psk_identity,
                ecdhe_pubkey: None,
            });
        }

        if rest.is_empty() {
            return None;
        }
        let pk_len = usize::from(rest[0]);
        if 1 + pk_len != rest.len() {
            return None;
        }
        Some(Self {
            psk_identity,
            ecdhe_pubkey: Some(rest[1..1 + pk_len].to_vec()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finished {
    pub verify_data: [u8; 12],
}

impl Finished {
    pub fn decode_body(data: &[u8]) -> Option<Self> {
        let verify_data: [u8; 12] = data.try_into().ok()?;
        Some(Self { verify_data })
    }
}
