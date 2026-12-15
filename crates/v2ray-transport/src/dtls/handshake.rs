use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use v2ray_common::{V2Error, V2Result};

use super::crypto::{
    derive_extended_master_secret, derive_legacy_master_secret, ecdhe_psk_pre_master_secret,
    psk_pre_master_secret, verify_data_client, verify_data_server, CipherSuiteId, EcdheKeypair,
    NamedCurve, RecordCipher, SUPPORTED_CURVES,
};
use super::wire::{
    build_alert_record, build_plaintext_record, coalesce_records, encode_canonical_handshake,
    fragment_handshake_message, split_handshake_fragments, split_records, AssembledHandshake,
    ClientHello, ClientKeyExchange, Finished, FragmentReassembler, HelloVerifyRequest,
    RecordHeader, ServerHello, ServerKeyExchange, ALERT_ACCESS_DENIED, ALERT_CLOSE_NOTIFY,
    ALERT_DECODE_ERROR, ALERT_HANDSHAKE_FAILURE, ALERT_ILLEGAL_PARAMETER,
    ALERT_INSUFFICIENT_SECURITY, ALERT_LEVEL_FATAL, ALERT_PROTOCOL_VERSION,
    DTLS_CONTENT_ALERT, DTLS_CONTENT_APPLICATION_DATA, DTLS_CONTENT_CHANGE_CIPHER_SPEC,
    DTLS_CONTENT_HANDSHAKE, DTLS_HANDSHAKE_CLIENT_HELLO, DTLS_HANDSHAKE_CLIENT_KEY_EXCHANGE,
    DTLS_HANDSHAKE_FINISHED, DTLS_HANDSHAKE_HEADER_LEN, DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST,
    DTLS_HANDSHAKE_SERVER_HELLO, DTLS_HANDSHAKE_SERVER_HELLO_DONE,
    DTLS_HANDSHAKE_SERVER_KEY_EXCHANGE, DTLS_RECORD_HEADER_LEN, DTLS_VERSION_1_0,
    DTLS_VERSION_1_2,
};
use super::ReplayWindow;

pub const DEFAULT_RETRANSMIT_INTERVAL: Duration = Duration::from_millis(250);
pub const MAX_RETRANSMIT_INTERVAL: Duration = Duration::from_secs(2);
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct ClientHandshakeConfig {
    pub psk: Vec<u8>,
    pub psk_identity: Vec<u8>,
    pub offered_suites: Vec<CipherSuiteId>,
    pub curves: Vec<NamedCurve>,
    pub mtu: usize,
    pub replay_window: u32,
    pub retransmit_interval: Duration,
    pub handshake_timeout: Duration,
    pub request_ems: bool,
}

impl ClientHandshakeConfig {
    pub fn new(
        psk: Vec<u8>,
        psk_identity: Vec<u8>,
        suite: CipherSuiteId,
        mtu: usize,
        replay_window: u32,
    ) -> Self {
        Self {
            psk,
            psk_identity,
            offered_suites: vec![suite],
            curves: SUPPORTED_CURVES.to_vec(),
            mtu: mtu.max(256),
            replay_window: replay_window.max(64),
            retransmit_interval: DEFAULT_RETRANSMIT_INTERVAL,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            request_ems: true,
        }
    }
}

pub struct ClientHandshakeOutput {
    pub tx_cipher: RecordCipher,
    pub rx_cipher: RecordCipher,
    pub tx_seq_epoch1: u64,
    pub rx_replay_epoch1: ReplayWindow,
    pub negotiated_suite: CipherSuiteId,
    pub ems_negotiated: bool,
    pub early_app_data: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ServerHandshakeConfig {
    pub psk: Vec<u8>,
    pub allowed_suites: Vec<CipherSuiteId>,
    pub mtu: usize,
    pub replay_window: u32,
    pub retransmit_interval: Duration,
    pub handshake_timeout: Duration,
    pub allow_ems: bool,
}

impl ServerHandshakeConfig {
    pub fn new(psk: Vec<u8>, suite: CipherSuiteId, mtu: usize, replay_window: u32) -> Self {
        Self {
            psk,
            allowed_suites: vec![suite],
            mtu: mtu.max(256),
            replay_window: replay_window.max(64),
            retransmit_interval: DEFAULT_RETRANSMIT_INTERVAL,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            allow_ems: true,
        }
    }
}

pub struct ServerHandshakeOutput {
    pub tx_cipher: RecordCipher,
    pub rx_cipher: RecordCipher,
    pub tx_seq_epoch0: u64,
    pub tx_seq_epoch1: u64,
    pub rx_replay_epoch1: ReplayWindow,
    pub negotiated_suite: CipherSuiteId,
    pub ems_negotiated: bool,
    pub peer_psk_identity: Vec<u8>,
    pub early_app_data: Vec<Vec<u8>>,
    /// Canonical 24-byte `Finished` handshake message for Flight 6 retransmission if client
    /// retransmits Flight 5 after server transitions to established state.
    pub flight6_fin_canonical: Vec<u8>,
}

fn build_epoch0_handshake_records(
    messages: &[(u8, u16, &[u8])],
    mtu: usize,
    epoch0_seq: &mut u64,
) -> Vec<Vec<u8>> {
    let max_frag_body = mtu
        .saturating_sub(DTLS_RECORD_HEADER_LEN + DTLS_HANDSHAKE_HEADER_LEN)
        .max(64);
    let mut records = Vec::new();
    for &(msg_type, msg_seq, body) in messages {
        for frag in fragment_handshake_message(msg_type, msg_seq, body, max_frag_body) {
            let rec = build_plaintext_record(DTLS_CONTENT_HANDSHAKE, 0, *epoch0_seq, &frag);
            *epoch0_seq = epoch0_seq.wrapping_add(1);
            records.push(rec);
        }
    }
    records
}

async fn send_datagrams_connected(udp: &UdpSocket, datagrams: &[Vec<u8>]) -> V2Result<()> {
    for dg in datagrams {
        udp.send(dg).await?;
    }
    Ok(())
}

async fn send_datagrams_to(
    udp: &UdpSocket,
    peer_addr: SocketAddr,
    datagrams: &[Vec<u8>],
) -> V2Result<()> {
    for dg in datagrams {
        udp.send_to(dg, peer_addr).await?;
    }
    Ok(())
}

fn next_backoff(cur: Duration) -> Duration {
    (cur * 2).min(MAX_RETRANSMIT_INTERVAL)
}

/// Execute the full RFC 6347 / `pion/dtls/v3` 6-flight client handshake over a connected UDP socket.
pub async fn run_client_handshake(
    udp: &UdpSocket,
    cfg: &ClientHandshakeConfig,
) -> V2Result<ClientHandshakeOutput> {
    if cfg.offered_suites.is_empty() {
        return Err(V2Error::config("DTLS client must offer at least one cipher suite"));
    }

    let deadline = Instant::now() + cfg.handshake_timeout;
    let mut epoch0_seq: u64 = 0;
    let mut epoch1_seq: u64 = 0;
    let mut rx_replay_e1 = ReplayWindow::new(cfg.replay_window);
    let mut frag_reasm = FragmentReassembler::new();
    let mut assembled_e0: BTreeMap<u16, AssembledHandshake> = BTreeMap::new();

    let mut client_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut client_random);

    let any_ecdhe = cfg.offered_suites.iter().any(|s| s.is_ecdhe());
    let ch1 = ClientHello {
        version: DTLS_VERSION_1_2,
        random: client_random,
        session_id: Vec::new(),
        cookie: Vec::new(),
        cipher_suites: cfg.offered_suites.iter().map(|s| s.id()).collect(),
        compression_methods: vec![0x00],
        ems: cfg.request_ems,
        renegotiation_info: true,
        supported_groups: if any_ecdhe {
            cfg.curves.clone()
        } else {
            Vec::new()
        },
        has_supported_groups: any_ecdhe,
        ec_point_formats: if any_ecdhe { vec![0x00] } else { Vec::new() },
    };
    let ch1_body = ch1.encode_body();

    // -------- Flight 1: ClientHello (msg_seq=0, empty cookie) -> expect HVR (or direct SH) --------
    let mut flight1_rto = cfg.retransmit_interval;
    let mut rbuf = vec![0u8; 65536];

    let send_ch = |body: &[u8], msg_seq: u16, seq0: &mut u64| -> Vec<Vec<u8>> {
        let recs = build_epoch0_handshake_records(
            &[(DTLS_HANDSHAKE_CLIENT_HELLO, msg_seq, body)],
            cfg.mtu,
            seq0,
        );
        coalesce_records(recs, cfg.mtu)
    };

    let dgs = send_ch(&ch1_body, 0, &mut epoch0_seq);
    send_datagrams_connected(udp, &dgs).await?;
    let mut next_retransmit = Instant::now() + flight1_rto;

    let mut cookie_opt: Option<Vec<u8>> = None;
    let mut skipped_hvr = false;
    let mut expected_rx_seq: u16 = 0;

    while cookie_opt.is_none() && !skipped_hvr {
        let now = Instant::now();
        if now >= deadline {
            return Err(V2Error::crypto("DTLS 1.2 handshake timed out in Flight 1"));
        }
        let wait = next_retransmit.min(deadline).saturating_duration_since(now);
        match tokio::time::timeout(wait, udp.recv(&mut rbuf)).await {
            Err(_) => {
                if Instant::now() >= deadline {
                    return Err(V2Error::crypto("DTLS 1.2 handshake timed out in Flight 1"));
                }
                flight1_rto = next_backoff(flight1_rto);
                let dgs = send_ch(&ch1_body, 0, &mut epoch0_seq);
                send_datagrams_connected(udp, &dgs).await?;
                next_retransmit = Instant::now() + flight1_rto;
            }
            Ok(Err(e)) => return Err(e.into()),
            Ok(Ok(n)) => {
                for (hdr, frag) in split_records(&rbuf[..n]) {
                    if hdr.epoch != 0 {
                        continue;
                    }
                    if hdr.content_type == DTLS_CONTENT_ALERT && frag.len() >= 2 {
                        if frag[0] == ALERT_LEVEL_FATAL || frag[1] == ALERT_CLOSE_NOTIFY {
                            return Err(V2Error::crypto(format!(
                                "DTLS server sent alert ({}, {}) during Flight 1",
                                frag[0], frag[1]
                            )));
                        }
                        continue;
                    }
                    if hdr.content_type != DTLS_CONTENT_HANDSHAKE {
                        continue;
                    }
                    for (hs_hdr, hs_frag) in split_handshake_fragments(frag) {
                        if let Some(msg) = frag_reasm.push(0, hs_hdr, hs_frag) {
                            assembled_e0.insert(msg.message_seq, msg);
                        }
                    }
                }
                if let Some(m0) = assembled_e0.get(&0) {
                    match m0.msg_type {
                        DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST => {
                            let hvr = HelloVerifyRequest::decode_body(&m0.body).ok_or_else(
                                || V2Error::crypto("malformed DTLS HelloVerifyRequest"),
                            )?;
                            if hvr.version != DTLS_VERSION_1_0 && hvr.version != DTLS_VERSION_1_2 {
                                return Err(V2Error::crypto(
                                    "unsupported DTLS version in HelloVerifyRequest",
                                ));
                            }
                            cookie_opt = Some(hvr.cookie);
                            expected_rx_seq = 1;
                        }
                        DTLS_HANDSHAKE_SERVER_HELLO => {
                            skipped_hvr = true;
                            expected_rx_seq = 0;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // -------- Flight 3: ClientHello with Cookie (msg_seq=1) -> expect Flight 4 (SH + [SKE] + SHD) --------
    let mut client_ch_seq: u16;
    let mut ch_body_cur: Vec<u8>;
    let mut ch_transcript_raw: Vec<u8>;

    if let Some(cookie) = cookie_opt {
        client_ch_seq = 1;
        let mut ch2 = ch1.clone();
        ch2.cookie = cookie;
        ch_body_cur = ch2.encode_body();
        ch_transcript_raw =
            encode_canonical_handshake(DTLS_HANDSHAKE_CLIENT_HELLO, client_ch_seq, &ch_body_cur);
        let dgs = send_ch(&ch_body_cur, client_ch_seq, &mut epoch0_seq);
        send_datagrams_connected(udp, &dgs).await?;
    } else {
        client_ch_seq = 0;
        ch_body_cur = ch1_body.clone();
        ch_transcript_raw =
            encode_canonical_handshake(DTLS_HANDSHAKE_CLIENT_HELLO, 0, &ch1_body);
    }

    let mut flight3_rto = cfg.retransmit_interval;
    next_retransmit = Instant::now() + flight3_rto;

    let (server_hello, sh_raw, ske_opt, ske_raw_opt, shd_raw, shd_seq, selected_suite) = loop {
        // Check if Flight 4 is already complete in `assembled_e0`
        if let Some(sh_msg) = assembled_e0.get(&expected_rx_seq) {
            if sh_msg.msg_type == DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST {
                // Server sent an updated HVR (RFC 6347 §4.2.1)
                let hvr = HelloVerifyRequest::decode_body(&sh_msg.body)
                    .ok_or_else(|| V2Error::crypto("malformed DTLS HelloVerifyRequest"))?;
                if hvr.version != DTLS_VERSION_1_0 && hvr.version != DTLS_VERSION_1_2 {
                    return Err(V2Error::crypto(
                        "unsupported DTLS version in HelloVerifyRequest",
                    ));
                }
                expected_rx_seq = expected_rx_seq.wrapping_add(1);
                client_ch_seq = client_ch_seq.wrapping_add(1);
                let mut ch_next = ch1.clone();
                ch_next.cookie = hvr.cookie;
                ch_body_cur = ch_next.encode_body();
                ch_transcript_raw = encode_canonical_handshake(
                    DTLS_HANDSHAKE_CLIENT_HELLO,
                    client_ch_seq,
                    &ch_body_cur,
                );
                let dgs = send_ch(&ch_body_cur, client_ch_seq, &mut epoch0_seq);
                send_datagrams_connected(udp, &dgs).await?;
                next_retransmit = Instant::now() + flight3_rto;
                continue;
            }
            if sh_msg.msg_type == DTLS_HANDSHAKE_SERVER_HELLO {
                let sh = ServerHello::decode_body(&sh_msg.body)
                    .ok_or_else(|| V2Error::crypto("malformed DTLS ServerHello"))?;
                if sh.version != DTLS_VERSION_1_2 {
                    return Err(V2Error::crypto("unsupported DTLS version in ServerHello"));
                }
                if sh.compression_method != 0 {
                    return Err(V2Error::crypto("unsupported DTLS compression method"));
                }
                let suite = CipherSuiteId::from_u16(sh.cipher_suite)
                    .filter(|s| cfg.offered_suites.contains(s))
                    .ok_or_else(|| {
                        V2Error::crypto(format!(
                            "server selected unoffered cipher suite 0x{:04x}",
                            sh.cipher_suite
                        ))
                    })?;

                let next1 = expected_rx_seq.wrapping_add(1);
                let next2 = expected_rx_seq.wrapping_add(2);
                if let Some(m1) = assembled_e0.get(&next1) {
                    if m1.msg_type == DTLS_HANDSHAKE_SERVER_KEY_EXCHANGE {
                        if let Some(m2) = assembled_e0.get(&next2) {
                            if m2.msg_type != DTLS_HANDSHAKE_SERVER_HELLO_DONE {
                                return Err(V2Error::crypto(
                                    "expected ServerHelloDone after ServerKeyExchange",
                                ));
                            }
                            let ske = ServerKeyExchange::decode_body(&m1.body, suite.is_ecdhe())
                                .ok_or_else(|| {
                                    V2Error::crypto("malformed DTLS ServerKeyExchange")
                                })?;
                            break (
                                sh,
                                sh_msg.canonical.clone(),
                                Some(ske),
                                Some(m1.canonical.clone()),
                                m2.canonical.clone(),
                                next2,
                                suite,
                            );
                        }
                    } else if m1.msg_type == DTLS_HANDSHAKE_SERVER_HELLO_DONE {
                        if suite.is_ecdhe() {
                            return Err(V2Error::crypto(
                                "missing mandatory ServerKeyExchange for ECDHE_PSK",
                            ));
                        }
                        break (
                            sh,
                            sh_msg.canonical.clone(),
                            None,
                            None,
                            m1.canonical.clone(),
                            next1,
                            suite,
                        );
                    }
                }
            }
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(V2Error::crypto("DTLS 1.2 handshake timed out in Flight 3"));
        }
        let wait = next_retransmit.min(deadline).saturating_duration_since(now);
        match tokio::time::timeout(wait, udp.recv(&mut rbuf)).await {
            Err(_) => {
                if Instant::now() >= deadline {
                    return Err(V2Error::crypto("DTLS 1.2 handshake timed out in Flight 3"));
                }
                flight3_rto = next_backoff(flight3_rto);
                let dgs = send_ch(&ch_body_cur, client_ch_seq, &mut epoch0_seq);
                send_datagrams_connected(udp, &dgs).await?;
                next_retransmit = Instant::now() + flight3_rto;
            }
            Ok(Err(e)) => return Err(e.into()),
            Ok(Ok(n)) => {
                for (hdr, frag) in split_records(&rbuf[..n]) {
                    if hdr.epoch != 0 {
                        continue;
                    }
                    if hdr.content_type == DTLS_CONTENT_ALERT && frag.len() >= 2 {
                        if frag[0] == ALERT_LEVEL_FATAL || frag[1] == ALERT_CLOSE_NOTIFY {
                            return Err(V2Error::crypto(format!(
                                "DTLS server sent alert ({}, {}) during Flight 3",
                                frag[0], frag[1]
                            )));
                        }
                        continue;
                    }
                    if hdr.content_type != DTLS_CONTENT_HANDSHAKE {
                        continue;
                    }
                    for (hs_hdr, hs_frag) in split_handshake_fragments(frag) {
                        if let Some(msg) = frag_reasm.push(0, hs_hdr, hs_frag) {
                            assembled_e0.insert(msg.message_seq, msg);
                        }
                    }
                }
            }
        }
    };

    // -------- Flight 5: CKE (epoch 0) + CCS (epoch 0) + Finished (epoch 1) --------
    let (pms, client_ecdhe_pub) = if selected_suite.is_ecdhe() {
        let ske = ske_opt.ok_or_else(|| V2Error::crypto("missing SKE for ECDHE_PSK"))?;
        let (curve, srv_pub) = ske
            .ecdhe
            .ok_or_else(|| V2Error::crypto("missing ECDHE params in SKE"))?;
        if !cfg.curves.contains(&curve) {
            return Err(V2Error::crypto("server selected unoffered elliptic curve"));
        }
        let kp = EcdheKeypair::generate(curve);
        let pub_bytes = kp.public_key_bytes();
        let z = kp
            .diffie_hellman(&srv_pub)
            .map_err(|e| V2Error::crypto(format!("client ECDH failed: {e}")))?;
        (ecdhe_psk_pre_master_secret(&z, &cfg.psk), Some(pub_bytes))
    } else {
        (psk_pre_master_secret(&cfg.psk), None)
    };

    let cke = ClientKeyExchange {
        psk_identity: cfg.psk_identity.clone(),
        ecdhe_pubkey: client_ecdhe_pub,
    };
    let cke_body = cke.encode_body();
    let cke_msg_seq = client_ch_seq.wrapping_add(1);
    let cke_raw =
        encode_canonical_handshake(DTLS_HANDSHAKE_CLIENT_KEY_EXCHANGE, cke_msg_seq, &cke_body);

    let mut client_transcript = Vec::with_capacity(512);
    client_transcript.extend_from_slice(&ch_transcript_raw);
    client_transcript.extend_from_slice(&sh_raw);
    if let Some(ref sr) = ske_raw_opt {
        client_transcript.extend_from_slice(sr);
    }
    client_transcript.extend_from_slice(&shd_raw);
    client_transcript.extend_from_slice(&cke_raw);

    let ems_negotiated = cfg.request_ems && server_hello.ems;
    let master_secret = if ems_negotiated {
        let session_hash: [u8; 32] = Sha256::digest(&client_transcript).into();
        derive_extended_master_secret(&pms, &session_hash)
    } else {
        derive_legacy_master_secret(&pms, &client_random, &server_hello.random)
    };

    let (tx_cipher, rx_cipher) = RecordCipher::derive_pair(
        selected_suite,
        &master_secret,
        &client_random,
        &server_hello.random,
    );

    let client_verify = verify_data_client(&master_secret, &client_transcript);
    let fin_msg_seq = cke_msg_seq.wrapping_add(1);
    let client_fin_raw =
        encode_canonical_handshake(DTLS_HANDSHAKE_FINISHED, fin_msg_seq, &client_verify);

    let mut server_transcript = Vec::with_capacity(client_transcript.len() + client_fin_raw.len());
    server_transcript.extend_from_slice(&client_transcript);
    server_transcript.extend_from_slice(&client_fin_raw);
    let expected_server_verify = verify_data_server(&master_secret, &server_transcript);
    let expected_server_fin_seq = shd_seq.wrapping_add(1);

    let build_flight5 = |seq0: &mut u64, seq1: &mut u64| -> Vec<Vec<u8>> {
        let mut recs = build_epoch0_handshake_records(
            &[(DTLS_HANDSHAKE_CLIENT_KEY_EXCHANGE, cke_msg_seq, &cke_body)],
            cfg.mtu,
            seq0,
        );
        let ccs = build_plaintext_record(DTLS_CONTENT_CHANGE_CIPHER_SPEC, 0, *seq0, &[0x01]);
        *seq0 = seq0.wrapping_add(1);
        recs.push(ccs);

        let fin_rec = tx_cipher.seal_record(DTLS_CONTENT_HANDSHAKE, 1, *seq1, &client_fin_raw);
        *seq1 = seq1.wrapping_add(1);
        recs.push(fin_rec);

        coalesce_records(recs, cfg.mtu)
    };

    let dgs = build_flight5(&mut epoch0_seq, &mut epoch1_seq);
    send_datagrams_connected(udp, &dgs).await?;

    let mut flight5_rto = cfg.retransmit_interval;
    next_retransmit = Instant::now() + flight5_rto;
    let mut got_server_finished = false;
    let mut early_app_data = Vec::new();

    while !got_server_finished {
        let now = Instant::now();
        if now >= deadline {
            return Err(V2Error::crypto("DTLS 1.2 handshake timed out in Flight 5"));
        }
        let wait = next_retransmit.min(deadline).saturating_duration_since(now);
        match tokio::time::timeout(wait, udp.recv(&mut rbuf)).await {
            Err(_) => {
                if Instant::now() >= deadline {
                    return Err(V2Error::crypto("DTLS 1.2 handshake timed out in Flight 5"));
                }
                flight5_rto = next_backoff(flight5_rto);
                let dgs = build_flight5(&mut epoch0_seq, &mut epoch1_seq);
                send_datagrams_connected(udp, &dgs).await?;
                next_retransmit = Instant::now() + flight5_rto;
            }
            Ok(Err(e)) => return Err(e.into()),
            Ok(Ok(n)) => {
                for (hdr, frag) in split_records(&rbuf[..n]) {
                    if hdr.epoch == 0 {
                        if hdr.content_type == DTLS_CONTENT_ALERT && frag.len() >= 2 {
                            if frag[0] == ALERT_LEVEL_FATAL || frag[1] == ALERT_CLOSE_NOTIFY {
                                return Err(V2Error::crypto(format!(
                                    "DTLS server sent alert ({}, {}) during Flight 5",
                                    frag[0], frag[1]
                                )));
                            }
                        }
                        continue;
                    }
                    if hdr.epoch != 1 {
                        continue;
                    }
                    let Some(plain) =
                        rx_cipher.open_fragment(hdr.content_type, hdr.epoch, hdr.seq, frag)
                    else {
                        continue;
                    };
                    if !rx_replay_e1.check_and_accept(hdr.seq) {
                        continue;
                    }
                    match hdr.content_type {
                        DTLS_CONTENT_ALERT => {
                            if plain.len() >= 2
                                && (plain[0] == ALERT_LEVEL_FATAL
                                    || plain[1] == ALERT_CLOSE_NOTIFY)
                            {
                                return Err(V2Error::crypto(format!(
                                    "DTLS server sent encrypted alert ({}, {})",
                                    plain[0], plain[1]
                                )));
                            }
                        }
                        DTLS_CONTENT_HANDSHAKE => {
                            for (hs_hdr, hs_frag) in split_handshake_fragments(&plain) {
                                if let Some(msg) = frag_reasm.push(1, hs_hdr, hs_frag) {
                                    if msg.msg_type == DTLS_HANDSHAKE_FINISHED
                                        && msg.message_seq == expected_server_fin_seq
                                    {
                                        let fin =
                                            Finished::decode_body(&msg.body).ok_or_else(|| {
                                                V2Error::crypto("malformed server Finished")
                                            })?;
                                        if !bool::from(
                                            fin.verify_data.ct_eq(&expected_server_verify),
                                        ) {
                                            let alert = build_alert_record(
                                                1,
                                                epoch1_seq,
                                                Some(&tx_cipher),
                                                ALERT_LEVEL_FATAL,
                                                ALERT_HANDSHAKE_FAILURE,
                                            );
                                            let _ = udp.send(&alert).await;
                                            return Err(V2Error::crypto(
                                                "DTLS server Finished verify_data mismatch",
                                            ));
                                        }
                                        got_server_finished = true;
                                    }
                                }
                            }
                        }
                        DTLS_CONTENT_APPLICATION_DATA => {
                            if !plain.is_empty() {
                                early_app_data.push(plain);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    Ok(ClientHandshakeOutput {
        tx_cipher,
        rx_cipher,
        tx_seq_epoch1: epoch1_seq,
        rx_replay_epoch1: rx_replay_e1,
        negotiated_suite: selected_suite,
        ems_negotiated,
        early_app_data,
    })
}

/// Execute the full RFC 6347 / `pion/dtls/v3` 6-flight server handshake over a demuxed per-peer
/// packet channel (`pkt_rx`) and shared listening `UdpSocket`.
pub async fn run_server_handshake(
    pkt_rx: &mut mpsc::Receiver<Vec<u8>>,
    udp: &UdpSocket,
    peer_addr: SocketAddr,
    cfg: &ServerHandshakeConfig,
    cancel: &CancellationToken,
) -> V2Result<ServerHandshakeOutput> {
    if cfg.allowed_suites.is_empty() {
        return Err(V2Error::config(
            "DTLS server must allow at least one cipher suite",
        ));
    }

    let deadline = Instant::now() + cfg.handshake_timeout;
    let mut epoch0_seq: u64 = 0;
    let mut epoch1_seq: u64 = 0;
    let mut rx_replay_e1 = ReplayWindow::new(cfg.replay_window);
    let mut frag_reasm = FragmentReassembler::new();
    let mut assembled_e0: BTreeMap<u16, AssembledHandshake> = BTreeMap::new();

    // Helper to send a fatal plaintext alert before aborting
    let send_fatal_e0 = |desc: u8, seq0: &mut u64| -> Vec<u8> {
        let rec = build_alert_record(0, *seq0, None, ALERT_LEVEL_FATAL, desc);
        *seq0 = seq0.wrapping_add(1);
        rec
    };

    // -------- Flight 0: Receive initial ClientHello (msg_seq=0) --------
    let ch1 = loop {
        if let Some(m0) = assembled_e0.get(&0) {
            if m0.msg_type == DTLS_HANDSHAKE_CLIENT_HELLO {
                let Some(ch) = ClientHello::decode_body(&m0.body) else {
                    let _ = udp
                        .send_to(&send_fatal_e0(ALERT_DECODE_ERROR, &mut epoch0_seq), peer_addr)
                        .await;
                    return Err(V2Error::crypto("malformed DTLS ClientHello (CH1)"));
                };
                if ch.version != DTLS_VERSION_1_2 {
                    let _ = udp
                        .send_to(
                            &send_fatal_e0(ALERT_PROTOCOL_VERSION, &mut epoch0_seq),
                            peer_addr,
                        )
                        .await;
                    return Err(V2Error::crypto("unsupported DTLS version in CH1"));
                }
                break ch;
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(V2Error::crypto("DTLS server timed out waiting for CH1"));
        }
        let wait = deadline.saturating_duration_since(now);
        let pkt = tokio::select! {
            _ = cancel.cancelled() => return Err(V2Error::PipeClosed),
            res = tokio::time::timeout(wait, pkt_rx.recv()) => match res {
                Ok(Some(p)) => p,
                Ok(None) => return Err(V2Error::PipeClosed),
                Err(_) => return Err(V2Error::crypto("DTLS server timed out waiting for CH1")),
            }
        };
        for (hdr, frag) in split_records(&pkt) {
            if hdr.epoch == 0 && hdr.content_type == DTLS_CONTENT_HANDSHAKE {
                for (hs_hdr, hs_frag) in split_handshake_fragments(frag) {
                    if let Some(msg) = frag_reasm.push(0, hs_hdr, hs_frag) {
                        assembled_e0.insert(msg.message_seq, msg);
                    }
                }
            }
        }
    };

    let initial_ch_hash = ch1.core_negotiation_hash();

    // -------- Flight 2: Send HelloVerifyRequest (msg_seq=0, 20-byte cookie) -> wait for CH2 --------
    let mut cookie = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut cookie);
    let hvr_body = HelloVerifyRequest {
        version: DTLS_VERSION_1_2,
        cookie: cookie.to_vec(),
    }
    .encode_body();

    let send_hvr = |seq0: &mut u64| -> Vec<Vec<u8>> {
        let recs = build_epoch0_handshake_records(
            &[(DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST, 0, &hvr_body)],
            cfg.mtu,
            seq0,
        );
        coalesce_records(recs, cfg.mtu)
    };

    let dgs = send_hvr(&mut epoch0_seq);
    send_datagrams_to(udp, peer_addr, &dgs).await?;

    let mut flight2_rto = cfg.retransmit_interval;
    let mut next_retransmit = Instant::now() + flight2_rto;

    let (ch2, ch2_raw) = loop {
        if let Some(m1) = assembled_e0.get(&1) {
            if m1.msg_type == DTLS_HANDSHAKE_CLIENT_HELLO {
                let Some(ch) = ClientHello::decode_body(&m1.body) else {
                    let _ = udp
                        .send_to(&send_fatal_e0(ALERT_DECODE_ERROR, &mut epoch0_seq), peer_addr)
                        .await;
                    return Err(V2Error::crypto("malformed DTLS ClientHello (CH2)"));
                };
                if ch.version != DTLS_VERSION_1_2 {
                    let _ = udp
                        .send_to(
                            &send_fatal_e0(ALERT_PROTOCOL_VERSION, &mut epoch0_seq),
                            peer_addr,
                        )
                        .await;
                    return Err(V2Error::crypto("unsupported DTLS version in CH2"));
                }
                if !bool::from(ch.cookie.ct_eq(&cookie)) {
                    let _ = udp
                        .send_to(&send_fatal_e0(ALERT_ACCESS_DENIED, &mut epoch0_seq), peer_addr)
                        .await;
                    return Err(V2Error::crypto("DTLS HelloVerifyRequest cookie mismatch"));
                }
                if ch.core_negotiation_hash() != initial_ch_hash {
                    let _ = udp
                        .send_to(
                            &send_fatal_e0(ALERT_ILLEGAL_PARAMETER, &mut epoch0_seq),
                            peer_addr,
                        )
                        .await;
                    return Err(V2Error::crypto(
                        "DTLS CH2 changed core parameters from CH1",
                    ));
                }
                break (ch, m1.canonical.clone());
            }
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(V2Error::crypto("DTLS server timed out waiting for CH2"));
        }
        let wait = next_retransmit.min(deadline).saturating_duration_since(now);
        let maybe_pkt = tokio::select! {
            _ = cancel.cancelled() => return Err(V2Error::PipeClosed),
            res = tokio::time::timeout(wait, pkt_rx.recv()) => match res {
                Ok(Some(p)) => Some(p),
                Ok(None) => return Err(V2Error::PipeClosed),
                Err(_) => None,
            }
        };

        let Some(pkt) = maybe_pkt else {
            if Instant::now() >= deadline {
                return Err(V2Error::crypto("DTLS server timed out waiting for CH2"));
            }
            flight2_rto = next_backoff(flight2_rto);
            let dgs = send_hvr(&mut epoch0_seq);
            send_datagrams_to(udp, peer_addr, &dgs).await?;
            next_retransmit = Instant::now() + flight2_rto;
            continue;
        };

        let mut saw_ch1_retransmit = false;
        for (hdr, frag) in split_records(&pkt) {
            if hdr.epoch != 0 {
                continue;
            }
            if hdr.content_type == DTLS_CONTENT_ALERT && frag.len() >= 2 {
                if frag[0] == ALERT_LEVEL_FATAL || frag[1] == ALERT_CLOSE_NOTIFY {
                    return Err(V2Error::crypto("DTLS client aborted with alert in Flight 2"));
                }
                continue;
            }
            if hdr.content_type != DTLS_CONTENT_HANDSHAKE {
                continue;
            }
            for (hs_hdr, hs_frag) in split_handshake_fragments(frag) {
                if hs_hdr.msg_type == DTLS_HANDSHAKE_CLIENT_HELLO && hs_hdr.message_seq == 0 {
                    saw_ch1_retransmit = true;
                }
                if let Some(msg) = frag_reasm.push(0, hs_hdr, hs_frag) {
                    assembled_e0.insert(msg.message_seq, msg);
                }
            }
        }
        if saw_ch1_retransmit && !assembled_e0.contains_key(&1) {
            let dgs = send_hvr(&mut epoch0_seq);
            send_datagrams_to(udp, peer_addr, &dgs).await?;
        }
    };

    // -------- Flight 4: Negotiate suite/curve, send SH (seq=1) + SKE (seq=2) + SHD (seq=3) --------
    // Match pion: first server-allowed suite that the client offered
    let selected_suite = cfg
        .allowed_suites
        .iter()
        .copied()
        .find(|s| ch2.cipher_suites.contains(&s.id()));
    let Some(selected_suite) = selected_suite else {
        let _ = udp
            .send_to(
                &send_fatal_e0(ALERT_INSUFFICIENT_SECURITY, &mut epoch0_seq),
                peer_addr,
            )
            .await;
        return Err(V2Error::crypto("no matching DTLS cipher suite"));
    };

    if !ch2.compression_methods.contains(&0x00) {
        let _ = udp
            .send_to(
                &send_fatal_e0(ALERT_HANDSHAKE_FAILURE, &mut epoch0_seq),
                peer_addr,
            )
            .await;
        return Err(V2Error::crypto("client did not offer null compression"));
    }

    let mut server_kp = if selected_suite.is_ecdhe() {
        let curve = if ch2.has_supported_groups {
            let Some(chosen) = ch2
                .supported_groups
                .iter()
                .copied()
                .find(|c| SUPPORTED_CURVES.contains(c))
            else {
                let _ = udp
                    .send_to(
                        &send_fatal_e0(ALERT_INSUFFICIENT_SECURITY, &mut epoch0_seq),
                        peer_addr,
                    )
                    .await;
                return Err(V2Error::crypto("no matching elliptic curve for ECDHE_PSK"));
            };
            chosen
        } else {
            NamedCurve::X25519
        };
        Some(EcdheKeypair::generate(curve))
    } else {
        None
    };

    let ems_negotiated = cfg.allow_ems && ch2.ems;
    let mut server_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut server_random);

    let sh = ServerHello {
        version: DTLS_VERSION_1_2,
        random: server_random,
        session_id: Vec::new(),
        cipher_suite: selected_suite.id(),
        compression_method: 0x00,
        ems: ems_negotiated,
        renegotiation_info: ch2.renegotiation_info,
        ec_point_formats: if selected_suite.is_ecdhe() {
            vec![0x00]
        } else {
            Vec::new()
        },
    };
    let sh_body = sh.encode_body();
    let sh_raw = encode_canonical_handshake(DTLS_HANDSHAKE_SERVER_HELLO, 1, &sh_body);

    // ALWAYS send SKE on server (matching Go `v2ray-core` where `PSKIdentityHint = []byte("")`).
    let ske = ServerKeyExchange {
        identity_hint: Vec::new(),
        ecdhe: server_kp
            .as_ref()
            .map(|kp| (kp.curve(), kp.public_key_bytes())),
    };
    let ske_body = ske.encode_body();
    let ske_raw = encode_canonical_handshake(DTLS_HANDSHAKE_SERVER_KEY_EXCHANGE, 2, &ske_body);

    let shd_raw = encode_canonical_handshake(DTLS_HANDSHAKE_SERVER_HELLO_DONE, 3, &[]);

    let build_flight4 = |seq0: &mut u64| -> Vec<Vec<u8>> {
        let recs = build_epoch0_handshake_records(
            &[
                (DTLS_HANDSHAKE_SERVER_HELLO, 1, &sh_body),
                (DTLS_HANDSHAKE_SERVER_KEY_EXCHANGE, 2, &ske_body),
                (DTLS_HANDSHAKE_SERVER_HELLO_DONE, 3, &[]),
            ],
            cfg.mtu,
            seq0,
        );
        coalesce_records(recs, cfg.mtu)
    };

    let dgs = build_flight4(&mut epoch0_seq);
    send_datagrams_to(udp, peer_addr, &dgs).await?;

    // -------- Receive Flight 5: CKE (seq=2, epoch 0) + CCS (epoch 0) + Finished (seq=3, epoch 1) --------
    let mut flight4_rto = cfg.retransmit_interval;
    next_retransmit = Instant::now() + flight4_rto;

    let mut cke_processed = false;
    let mut rx_cipher_opt: Option<RecordCipher> = None;
    let mut tx_cipher_opt: Option<RecordCipher> = None;
    let mut master_secret_opt: Option<[u8; 48]> = None;
    let mut client_transcript = Vec::new();
    let mut peer_psk_identity = Vec::new();
    let mut queued_epoch1: Vec<(RecordHeader, Vec<u8>)> = Vec::new();
    let mut client_fin_raw = Vec::new();
    let mut got_client_finished = false;
    let mut early_app_data = Vec::new();

    while !got_client_finished {
        let now = Instant::now();
        if now >= deadline {
            return Err(V2Error::crypto("DTLS server timed out waiting for Flight 5"));
        }
        let wait = next_retransmit.min(deadline).saturating_duration_since(now);
        let maybe_pkt = tokio::select! {
            _ = cancel.cancelled() => return Err(V2Error::PipeClosed),
            res = tokio::time::timeout(wait, pkt_rx.recv()) => match res {
                Ok(Some(p)) => Some(p),
                Ok(None) => return Err(V2Error::PipeClosed),
                Err(_) => None,
            }
        };

        let Some(pkt) = maybe_pkt else {
            if Instant::now() >= deadline {
                return Err(V2Error::crypto("DTLS server timed out waiting for Flight 5"));
            }
            flight4_rto = next_backoff(flight4_rto);
            let dgs = build_flight4(&mut epoch0_seq);
            send_datagrams_to(udp, peer_addr, &dgs).await?;
            next_retransmit = Instant::now() + flight4_rto;
            continue;
        };

        let mut saw_ch2_retransmit = false;
        for (hdr, frag) in split_records(&pkt) {
            match hdr.epoch {
                0 => match hdr.content_type {
                    DTLS_CONTENT_ALERT => {
                        if frag.len() >= 2
                            && (frag[0] == ALERT_LEVEL_FATAL || frag[1] == ALERT_CLOSE_NOTIFY)
                        {
                            return Err(V2Error::crypto(format!(
                                "DTLS client sent alert ({}, {}) in Flight 5",
                                frag[0], frag[1]
                            )));
                        }
                    }
                    DTLS_CONTENT_CHANGE_CIPHER_SPEC => {}
                    DTLS_CONTENT_HANDSHAKE => {
                        for (hs_hdr, hs_frag) in split_handshake_fragments(frag) {
                            if hs_hdr.msg_type == DTLS_HANDSHAKE_CLIENT_HELLO
                                && hs_hdr.message_seq == 1
                            {
                                saw_ch2_retransmit = true;
                            }
                            if let Some(msg) = frag_reasm.push(0, hs_hdr, hs_frag) {
                                assembled_e0.insert(msg.message_seq, msg);
                            }
                        }
                    }
                    _ => {}
                },
                1 => {
                    queued_epoch1.push((hdr, frag.to_vec()));
                }
                _ => {}
            }
        }

        if !cke_processed {
            if let Some(m2) = assembled_e0.get(&2) {
                if m2.msg_type == DTLS_HANDSHAKE_CLIENT_KEY_EXCHANGE {
                    let Some(cke) =
                        ClientKeyExchange::decode_body(&m2.body, selected_suite.is_ecdhe())
                    else {
                        let _ = udp
                            .send_to(
                                &send_fatal_e0(ALERT_DECODE_ERROR, &mut epoch0_seq),
                                peer_addr,
                            )
                            .await;
                        return Err(V2Error::crypto("malformed DTLS ClientKeyExchange"));
                    };
                    peer_psk_identity = cke.psk_identity;

                    let pms = if selected_suite.is_ecdhe() {
                        let Some(cli_pub) = cke.ecdhe_pubkey else {
                            let _ = udp
                                .send_to(
                                    &send_fatal_e0(ALERT_DECODE_ERROR, &mut epoch0_seq),
                                    peer_addr,
                                )
                                .await;
                            return Err(V2Error::crypto("missing ECDHE pubkey in CKE"));
                        };
                        let kp = server_kp.take().expect("server ECDHE keypair");
                        let z = match kp.diffie_hellman(&cli_pub) {
                            Ok(z) => z,
                            Err(e) => {
                                let _ = udp
                                    .send_to(
                                        &send_fatal_e0(ALERT_ILLEGAL_PARAMETER, &mut epoch0_seq),
                                        peer_addr,
                                    )
                                    .await;
                                return Err(V2Error::crypto(format!("server ECDH failed: {e}")));
                            }
                        };
                        ecdhe_psk_pre_master_secret(&z, &cfg.psk)
                    } else {
                        psk_pre_master_secret(&cfg.psk)
                    };

                    client_transcript.clear();
                    client_transcript.extend_from_slice(&ch2_raw);
                    client_transcript.extend_from_slice(&sh_raw);
                    client_transcript.extend_from_slice(&ske_raw);
                    client_transcript.extend_from_slice(&shd_raw);
                    client_transcript.extend_from_slice(&m2.canonical);

                    let ms = if ems_negotiated {
                        let session_hash: [u8; 32] = Sha256::digest(&client_transcript).into();
                        derive_extended_master_secret(&pms, &session_hash)
                    } else {
                        derive_legacy_master_secret(&pms, &ch2.random, &server_random)
                    };
                    let (client_tx, server_tx) = RecordCipher::derive_pair(
                        selected_suite,
                        &ms,
                        &ch2.random,
                        &server_random,
                    );
                    rx_cipher_opt = Some(client_tx);
                    tx_cipher_opt = Some(server_tx);
                    master_secret_opt = Some(ms);
                    cke_processed = true;
                }
            } else if saw_ch2_retransmit {
                let dgs = build_flight4(&mut epoch0_seq);
                send_datagrams_to(udp, peer_addr, &dgs).await?;
            }
        }

        if let (Some(ref rx_c), Some(ref tx_c), Some(ref ms)) =
            (&rx_cipher_opt, &tx_cipher_opt, &master_secret_opt)
        {
            for (hdr, frag) in queued_epoch1.drain(..) {
                let Some(plain) = rx_c.open_fragment(hdr.content_type, hdr.epoch, hdr.seq, &frag)
                else {
                    continue;
                };
                if !rx_replay_e1.check_and_accept(hdr.seq) {
                    continue;
                }
                match hdr.content_type {
                    DTLS_CONTENT_ALERT => {
                        if plain.len() >= 2
                            && (plain[0] == ALERT_LEVEL_FATAL || plain[1] == ALERT_CLOSE_NOTIFY)
                        {
                            return Err(V2Error::crypto("DTLS client sent encrypted alert"));
                        }
                    }
                    DTLS_CONTENT_HANDSHAKE => {
                        for (hs_hdr, hs_frag) in split_handshake_fragments(&plain) {
                            if let Some(msg) = frag_reasm.push(1, hs_hdr, hs_frag) {
                                if msg.msg_type == DTLS_HANDSHAKE_FINISHED && msg.message_seq == 3 {
                                    let fin = Finished::decode_body(&msg.body).ok_or_else(|| {
                                        V2Error::crypto("malformed client Finished")
                                    })?;
                                    let expected_cli = verify_data_client(ms, &client_transcript);
                                    if !bool::from(fin.verify_data.ct_eq(&expected_cli)) {
                                        let alert = build_alert_record(
                                            1,
                                            epoch1_seq,
                                            Some(tx_c),
                                            ALERT_LEVEL_FATAL,
                                            ALERT_HANDSHAKE_FAILURE,
                                        );
                                        let _ = udp.send_to(&alert, peer_addr).await;
                                        return Err(V2Error::crypto(
                                            "DTLS client Finished verify_data mismatch",
                                        ));
                                    }
                                    client_fin_raw = msg.canonical;
                                    got_client_finished = true;
                                }
                            }
                        }
                    }
                    DTLS_CONTENT_APPLICATION_DATA => {
                        if !plain.is_empty() {
                            early_app_data.push(plain);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // -------- Flight 6: Server CCS (epoch 0) + Encrypted Finished (seq=4, epoch 1) --------
    let rx_cipher = rx_cipher_opt.expect("rx_cipher initialized");
    let tx_cipher = tx_cipher_opt.expect("tx_cipher initialized");
    let ms = master_secret_opt.expect("master_secret initialized");

    let mut server_transcript = Vec::with_capacity(client_transcript.len() + client_fin_raw.len());
    server_transcript.extend_from_slice(&client_transcript);
    server_transcript.extend_from_slice(&client_fin_raw);
    let server_verify = verify_data_server(&ms, &server_transcript);
    let server_fin_raw = encode_canonical_handshake(DTLS_HANDSHAKE_FINISHED, 4, &server_verify);

    let ccs = build_plaintext_record(DTLS_CONTENT_CHANGE_CIPHER_SPEC, 0, epoch0_seq, &[0x01]);
    epoch0_seq = epoch0_seq.wrapping_add(1);
    let fin_rec = tx_cipher.seal_record(DTLS_CONTENT_HANDSHAKE, 1, epoch1_seq, &server_fin_raw);
    epoch1_seq = epoch1_seq.wrapping_add(1);

    let flight6_dgs = coalesce_records(vec![ccs, fin_rec], cfg.mtu);
    send_datagrams_to(udp, peer_addr, &flight6_dgs).await?;

    Ok(ServerHandshakeOutput {
        tx_cipher,
        rx_cipher,
        tx_seq_epoch0: epoch0_seq,
        tx_seq_epoch1: epoch1_seq,
        rx_replay_epoch1: rx_replay_e1,
        negotiated_suite: selected_suite,
        ems_negotiated,
        peer_psk_identity,
        early_app_data,
        flight6_fin_canonical: server_fin_raw,
    })
}
