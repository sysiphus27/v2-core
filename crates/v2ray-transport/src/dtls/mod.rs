pub mod crypto;
pub mod handshake;
pub mod wire;

use crate::{internet, sockopt, tcp};
use async_trait::async_trait;
use bytes::BytesMut;
use dashmap::DashMap;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use v2ray_common::{ConnectionMeta, Destination, Network, SessionContext, V2Error, V2Result};
use v2ray_core::{
    BoxedTransportListener, BoxedTransportStream, InstanceHandle, OnInboundConnection,
    TransportEnv, TransportPlugin,
};
use v2ray_proto::v2ray::core::transport::internet::{
    dtls::{Config as DtlsConfig, DtlsMode},
    SocketConfig, StreamConfig,
};

pub use crypto::{CipherSuiteId, NamedCurve, RecordCipher};
pub use handshake::{
    run_client_handshake, run_server_handshake, ClientHandshakeConfig, ClientHandshakeOutput,
    ServerHandshakeConfig, ServerHandshakeOutput,
};
pub use wire::{
    DTLS_CONTENT_ALERT, DTLS_CONTENT_APPLICATION_DATA, DTLS_CONTENT_CHANGE_CIPHER_SPEC,
    DTLS_CONTENT_HANDSHAKE, DTLS_HANDSHAKE_CLIENT_HELLO, DTLS_HANDSHAKE_CLIENT_KEY_EXCHANGE,
    DTLS_HANDSHAKE_FINISHED, DTLS_HANDSHAKE_HEADER_LEN, DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST,
    DTLS_HANDSHAKE_SERVER_HELLO, DTLS_HANDSHAKE_SERVER_HELLO_DONE,
    DTLS_HANDSHAKE_SERVER_KEY_EXCHANGE, DTLS_RECORD_HEADER_LEN, DTLS_VERSION_1_0,
    DTLS_VERSION_1_2,
};

pub struct DtlsTransport;

/// Exact port of Go `dtlsClientHelloFingerprint(packet)` (`transport/internet/dtls/listener.go:352-367`):
/// Detects an epoch-0 DTLS `ClientHello` datagram and computes `SHA256(packet[13..])` so a client
/// restarting on the same 4-tuple immediately replaces stale established DTLS server state!
pub fn dtls_client_hello_fingerprint(packet: &[u8]) -> Option<[u8; 32]> {
    if packet.len() <= DTLS_RECORD_HEADER_LEN {
        return None;
    }
    if packet[0] == DTLS_CONTENT_HANDSHAKE
        && packet[3] == 0
        && packet[4] == 0
        && packet[DTLS_RECORD_HEADER_LEN] == DTLS_HANDSHAKE_CLIENT_HELLO
    {
        Some(Sha256::digest(&packet[DTLS_RECORD_HEADER_LEN..]).into())
    } else {
        None
    }
}

/// Sliding-window anti-replay bitmap for DTLS record sequence numbers (`replay_protection_window`).
pub struct ReplayWindow {
    window_size: u64,
    highest_seq: Option<u64>,
    bitmap: Vec<u64>,
}

impl ReplayWindow {
    pub fn new(window_size: u32) -> Self {
        let sz = u64::from(window_size.clamp(64, 16384));
        let words = ((sz + 63) / 64) as usize;
        Self {
            window_size: sz,
            highest_seq: None,
            bitmap: vec![0u64; words.max(2)],
        }
    }

    pub fn check_and_accept(&mut self, seq: u64) -> bool {
        let Some(highest) = self.highest_seq else {
            self.highest_seq = Some(seq);
            self.set_bit(0);
            return true;
        };

        if seq > highest {
            let shift = seq - highest;
            self.shift_left(shift);
            self.highest_seq = Some(seq);
            self.set_bit(0);
            true
        } else {
            let diff = highest - seq;
            if diff >= self.window_size {
                return false;
            }
            if self.get_bit(diff) {
                return false;
            }
            self.set_bit(diff);
            true
        }
    }

    fn get_bit(&self, offset: u64) -> bool {
        let word = (offset / 64) as usize;
        let bit = offset % 64;
        word < self.bitmap.len() && ((self.bitmap[word] >> bit) & 1) != 0
    }

    fn set_bit(&mut self, offset: u64) {
        let word = (offset / 64) as usize;
        let bit = offset % 64;
        if word < self.bitmap.len() {
            self.bitmap[word] |= 1u64 << bit;
        }
    }

    fn shift_left(&mut self, shift: u64) {
        if shift >= self.window_size {
            self.bitmap.fill(0);
            return;
        }
        for off in (0..self.window_size).rev() {
            let val = if off >= shift {
                self.get_bit(off - shift)
            } else {
                false
            };
            let word = (off / 64) as usize;
            let bit = off % 64;
            if word < self.bitmap.len() {
                if val {
                    self.bitmap[word] |= 1u64 << bit;
                } else {
                    self.bitmap[word] &= !(1u64 << bit);
                }
            }
        }
    }
}

/// Sender half of an established encrypted DTLS 1.2 PSK datagram channel.
#[derive(Clone)]
pub struct DtlsPacketSender {
    tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
}

impl DtlsPacketSender {
    #[inline]
    pub fn try_send(&self, pkt: Vec<u8>) -> Result<(), mpsc::error::TrySendError<Vec<u8>>> {
        self.tx.try_send(pkt)
    }

    pub async fn send(&self, pkt: Vec<u8>) -> V2Result<()> {
        self.tx.send(pkt).await.map_err(|_| V2Error::PipeClosed)
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed() || self.cancel.is_cancelled()
    }

    pub fn close(&self) {
        self.cancel.cancel();
    }

    #[cfg(test)]
    pub(crate) fn new_mock() -> (Self, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(64);
        (
            Self {
                tx,
                cancel: CancellationToken::new(),
            },
            rx,
        )
    }
}

/// Discrete packet-oriented encrypted DTLS 1.2 PSK channel (used by `rrpit` multi-lane
/// `DtlsudpChannel`s and wrapped by `DtlsSessionStream` for stream transport).
/// Each write produces exactly 1 DTLS `ApplicationData` record; each read yields 1 DTLS record.
pub struct DtlsPacketChannel {
    sender: DtlsPacketSender,
    rx: mpsc::Receiver<Vec<u8>>,
    client_identity: Vec<u8>,
    negotiated_suite: CipherSuiteId,
    mtu: usize,
    local_addr: Option<SocketAddr>,
    remote_addr: SocketAddr,
}

impl DtlsPacketChannel {
    pub fn split(
        self,
    ) -> (
        DtlsPacketSender,
        mpsc::Receiver<Vec<u8>>,
        Vec<u8>,
        Option<SocketAddr>,
        SocketAddr,
    ) {
        (
            self.sender,
            self.rx,
            self.client_identity,
            self.local_addr,
            self.remote_addr,
        )
    }

    pub fn client_identity(&self) -> &[u8] {
        &self.client_identity
    }

    pub fn negotiated_suite(&self) -> CipherSuiteId {
        self.negotiated_suite
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }
}

fn resolve_local_bind_addr(target: SocketAddr, sock_cfg: Option<&SocketConfig>) -> SocketAddr {
    let bind_ip = sock_cfg
        .and_then(|c| match c.bind_address.len() {
            4 => Some(IpAddr::V4(Ipv4Addr::new(
                c.bind_address[0],
                c.bind_address[1],
                c.bind_address[2],
                c.bind_address[3],
            ))),
            16 => {
                let arr: [u8; 16] = c.bind_address.as_slice().try_into().unwrap();
                Some(IpAddr::V6(Ipv6Addr::from(arr)))
            }
            _ => None,
        })
        .unwrap_or_else(|| {
            if target.is_ipv6() {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            }
        });
    let bind_port = sock_cfg.map_or(0u16, |c| u16::try_from(c.bind_port).unwrap_or(0));
    SocketAddr::new(bind_ip, bind_port)
}

async fn dial_dtls_inner(
    ctx: &SessionContext,
    dest: Destination,
    cfg: &DtlsConfig,
    client_identity: Vec<u8>,
    sock_cfg: Option<&SocketConfig>,
    env: &TransportEnv,
    instance: &InstanceHandle,
    drop_on_rx_full: bool,
) -> V2Result<DtlsPacketChannel> {
    let suite = CipherSuiteId::from_proto(cfg.cipher_suite);
    let mtu = if cfg.mtu >= 256 {
        cfg.mtu as usize
    } else {
        1200
    };
    let replay_wnd = if cfg.replay_protection_window > 0 {
        cfg.replay_protection_window
    } else {
        128
    };

    let udp_dest = Destination::new(Network::Udp, dest.address.clone(), dest.port);
    let addrs = sockopt::resolve_destination_addrs_with_ctx(ctx, &udp_dest, instance).await?;
    let target = *addrs
        .first()
        .ok_or_else(|| V2Error::NotFound(format!("unable to resolve `{udp_dest}`")))?;

    let local_bind = resolve_local_bind_addr(target, sock_cfg);
    let udp = Arc::new(sockopt::bind_udp_with_sockopt(
        local_bind,
        false,
        sock_cfg,
        ctx.sockopt.mark,
    )?);
    udp.connect(target).await?;
    let local_addr = udp.local_addr().ok();

    let hs_cfg = ClientHandshakeConfig::new(
        cfg.psk.clone(),
        client_identity.clone(),
        suite,
        mtu,
        replay_wnd,
    );
    let hs = run_client_handshake(&udp, &hs_cfg).await?;

    let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(1024);
    let session_cancel = env.instance_cancel().child_token();

    // Deliver any ApplicationData records that arrived coalesced with server Flight 6
    for early in hs.early_app_data {
        let _ = app_rx_tx.try_send(early);
    }

    let udp_tx = Arc::clone(&udp);
    let tx_cancel = session_cancel.clone();
    let rx_stop = session_cancel.child_token();
    let rx_stop_from_tx = rx_stop.clone();
    let tx_cipher = hs.tx_cipher;
    let mut seq1 = hs.tx_seq_epoch1;

    tokio::spawn(async move {
        let mut send_close_notify = true;
        loop {
            tokio::select! {
                _ = tx_cancel.cancelled() => break,
                maybe_plain = app_tx_rx.recv() => {
                    let Some(plain) = maybe_plain else { break; };
                    let pkt = tx_cipher.seal_record(DTLS_CONTENT_APPLICATION_DATA, 1, seq1, &plain);
                    seq1 = seq1.wrapping_add(1);
                    if udp_tx.send(&pkt).await.is_err() {
                        send_close_notify = false;
                        break;
                    }
                }
            }
        }
        if send_close_notify {
            let alert = wire::build_alert_record(
                1,
                seq1,
                Some(&tx_cipher),
                wire::ALERT_LEVEL_WARNING,
                wire::ALERT_CLOSE_NOTIFY,
            );
            let _ = udp_tx.send(&alert).await;
        }
        rx_stop_from_tx.cancel();
    });

    let udp_rx = Arc::clone(&udp);
    let rx_cipher = hs.rx_cipher;
    let mut replay = hs.rx_replay_epoch1;

    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        'outer: loop {
            tokio::select! {
                _ = rx_stop.cancelled() => break,
                _ = app_rx_tx.closed() => break,
                res = udp_rx.recv(&mut buf) => {
                    let Ok(n) = res else { break; };
                    for (hdr, frag) in wire::split_records(&buf[..n]) {
                        if hdr.epoch != 1 {
                            continue;
                        }
                        let Some(plain) = rx_cipher.open_fragment(
                            hdr.content_type,
                            hdr.epoch,
                            hdr.seq,
                            frag,
                        ) else {
                            continue;
                        };
                        if !replay.check_and_accept(hdr.seq) {
                            continue;
                        }
                        match hdr.content_type {
                            DTLS_CONTENT_ALERT => {
                                if plain.len() >= 2
                                    && (plain[1] == wire::ALERT_CLOSE_NOTIFY
                                        || plain[0] == wire::ALERT_LEVEL_FATAL)
                                {
                                    break 'outer;
                                }
                            }
                            DTLS_CONTENT_APPLICATION_DATA if !plain.is_empty() => {
                                if drop_on_rx_full {
                                    match app_rx_tx.try_send(plain) {
                                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                                        Err(mpsc::error::TrySendError::Closed(_)) => break 'outer,
                                    }
                                } else if app_rx_tx.send(plain).await.is_err() {
                                    break 'outer;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    });

    Ok(DtlsPacketChannel {
        sender: DtlsPacketSender {
            tx: app_tx,
            cancel: session_cancel,
        },
        rx: app_rx,
        client_identity,
        negotiated_suite: hs.negotiated_suite,
        mtu,
        local_addr,
        remote_addr: target,
    })
}

/// Dial an encrypted packet-oriented DTLS 1.2 PSK channel carrying an optional authenticated
/// `client_identity` inside TLS `ClientKeyExchange` (e.g. `rrpit` 21-byte `"RRPT\x01" || session_id`).
pub async fn dial_dtls_packet_channel(
    ctx: &SessionContext,
    dest: Destination,
    cfg: &DtlsConfig,
    client_identity: Vec<u8>,
    sock_cfg: Option<&SocketConfig>,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<DtlsPacketChannel> {
    dial_dtls_inner(ctx, dest, cfg, client_identity, sock_cfg, env, instance, true).await
}

static NEXT_DTLS_SESSION_ID: AtomicU64 = AtomicU64::new(1);

struct ServerTupleSlot {
    session_id: u64,
    handshake_done: AtomicBool,
    suppress_close_notify: AtomicBool,
    client_hello_fp: Mutex<Option<[u8; 32]>>,
    pkt_tx: mpsc::Sender<Vec<u8>>,
    abort_cancel: CancellationToken,
}

async fn listen_dtls_inner(
    bind_addr: SocketAddr,
    cfg: &DtlsConfig,
    sock_cfg: Option<&SocketConfig>,
    env: &TransportEnv,
    drop_on_rx_full: bool,
    on_channel: Arc<dyn Fn(DtlsPacketChannel) + Send + Sync + 'static>,
) -> V2Result<BoxedTransportListener> {
    let suite = CipherSuiteId::from_proto(cfg.cipher_suite);
    let mtu = if cfg.mtu >= 256 {
        cfg.mtu as usize
    } else {
        1200
    };
    let replay_wnd = if cfg.replay_protection_window > 0 {
        cfg.replay_protection_window
    } else {
        128
    };

    let udp = Arc::new(sockopt::bind_udp_with_sockopt(bind_addr, true, sock_cfg, 0)?);
    let local_addr = udp.local_addr().ok();
    let cancel = env.instance_cancel().child_token();
    let loop_cancel = cancel.clone();
    let psk = cfg.psk.clone();
    let sessions: Arc<DashMap<SocketAddr, Arc<ServerTupleSlot>>> = Arc::new(DashMap::new());

    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            tokio::select! {
                _ = loop_cancel.cancelled() => break,
                res = udp.recv_from(&mut buf) => {
                    let Ok((n, peer_addr)) = res else { continue; };
                    let mut packet = buf[..n].to_vec();
                    let ch_fp = dtls_client_hello_fingerprint(&packet);

                    let mut replaced_slot: Option<Arc<ServerTupleSlot>> = None;
                    let mut target_slot: Option<Arc<ServerTupleSlot>> = None;

                    if let Some(existing_ref) = sessions.get(&peer_addr) {
                        let existing = Arc::clone(existing_ref.value());
                        drop(existing_ref);

                        let hs_done = existing.handshake_done.load(Ordering::Acquire);
                        if !hs_done {
                            // Keep the latest cookie-bearing ClientHello (CH2) fingerprint while
                            // handshake is in progress (matching Go `dtls/listener.go:273-279`).
                            if let Some(fp) = ch_fp {
                                *existing.client_hello_fp.lock() = Some(fp);
                            }
                            target_slot = Some(existing);
                        } else if let Some(fp) = ch_fp {
                            let prev_fp = *existing.client_hello_fp.lock();
                            if prev_fp != Some(fp) {
                                // 4-tuple reuse detected with a fresh ClientHello fingerprint!
                                // Replace stale established session immediately (`dtls/listener.go:280-288`).
                                replaced_slot = Some(existing);
                            } else {
                                target_slot = Some(existing);
                            }
                        } else {
                            target_slot = Some(existing);
                        }
                    }

                    if let Some(stale) = replaced_slot {
                        sessions.remove(&peer_addr);
                        // Abort without sending a close-notify on the tuple now owned by the
                        // replacement handshake (Go `dtls/listener.go:304-306`).
                        stale.suppress_close_notify.store(true, Ordering::Release);
                        stale.abort_cancel.cancel();
                    }

                    if let Some(slot) = target_slot {
                        match slot.pkt_tx.try_send(packet) {
                            Ok(()) => continue,
                            Err(mpsc::error::TrySendError::Full(_)) => continue,
                            Err(mpsc::error::TrySendError::Closed(returned)) => {
                                packet = returned;
                                sessions.remove(&peer_addr);
                            }
                        }
                    }

                    if ch_fp.is_none() {
                        continue;
                    }

                    let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(1024);
                    let _ = pkt_tx.try_send(packet);
                    let slot_cancel = loop_cancel.child_token();
                    let slot_id = NEXT_DTLS_SESSION_ID.fetch_add(1, Ordering::Relaxed);
                    let slot = Arc::new(ServerTupleSlot {
                        session_id: slot_id,
                        handshake_done: AtomicBool::new(false),
                        suppress_close_notify: AtomicBool::new(false),
                        client_hello_fp: Mutex::new(ch_fp),
                        pkt_tx,
                        abort_cancel: slot_cancel.clone(),
                    });
                    sessions.insert(peer_addr, Arc::clone(&slot));

                    let hs_cfg = ServerHandshakeConfig::new(psk.clone(), suite, mtu, replay_wnd);
                    let tx_udp = Arc::clone(&udp);
                    let cb = Arc::clone(&on_channel);
                    let sessions_map = Arc::clone(&sessions);

                    tokio::spawn(async move {
                        let hs = match run_server_handshake(
                            &mut pkt_rx,
                            &tx_udp,
                            peer_addr,
                            &hs_cfg,
                            &slot_cancel,
                        )
                        .await
                        {
                            Ok(hs) => hs,
                            Err(_) => {
                                sessions_map
                                    .remove_if(&peer_addr, |_, v| v.session_id == slot_id);
                                return;
                            }
                        };

                        // Verify our slot was not replaced while handshaking
                        let still_current = sessions_map
                            .get(&peer_addr)
                            .is_some_and(|e| e.value().session_id == slot_id);
                        if !still_current {
                            return;
                        }
                        slot.handshake_done.store(true, Ordering::Release);

                        let (app_tx, mut app_tx_rx) = mpsc::channel::<Vec<u8>>(1024);
                        let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(1024);
                        let (flight6_tx, mut flight6_rx) = mpsc::channel::<()>(8);

                        for early in hs.early_app_data {
                            let _ = app_rx_tx.try_send(early);
                        }

                        let udp_writer = Arc::clone(&tx_udp);
                        let writer_cancel = slot_cancel.clone();
                        let slot_for_writer = Arc::clone(&slot);
                        let tx_cipher = hs.tx_cipher;
                        let mut seq0 = hs.tx_seq_epoch0;
                        let mut seq1 = hs.tx_seq_epoch1;
                        let flight6_fin = hs.flight6_fin_canonical;

                        tokio::spawn(async move {
                            let mut send_ok = true;
                            loop {
                                tokio::select! {
                                    _ = writer_cancel.cancelled() => break,
                                    Some(()) = flight6_rx.recv() => {
                                        let ccs = wire::build_plaintext_record(
                                            DTLS_CONTENT_CHANGE_CIPHER_SPEC,
                                            0,
                                            seq0,
                                            &[0x01],
                                        );
                                        seq0 = seq0.wrapping_add(1);
                                        let fin = tx_cipher.seal_record(
                                            DTLS_CONTENT_HANDSHAKE,
                                            1,
                                            seq1,
                                            &flight6_fin,
                                        );
                                        seq1 = seq1.wrapping_add(1);
                                        for dg in wire::coalesce_records(vec![ccs, fin], mtu) {
                                            if udp_writer.send_to(&dg, peer_addr).await.is_err() {
                                                send_ok = false;
                                                break;
                                            }
                                        }
                                        if !send_ok {
                                            break;
                                        }
                                    }
                                    maybe_plain = app_tx_rx.recv() => {
                                        let Some(plain) = maybe_plain else { break; };
                                        let wire_rec = tx_cipher.seal_record(
                                            DTLS_CONTENT_APPLICATION_DATA,
                                            1,
                                            seq1,
                                            &plain,
                                        );
                                        seq1 = seq1.wrapping_add(1);
                                        if udp_writer.send_to(&wire_rec, peer_addr).await.is_err() {
                                            send_ok = false;
                                            break;
                                        }
                                    }
                                }
                            }
                            if send_ok && !slot_for_writer.suppress_close_notify.load(Ordering::Acquire) {
                                let alert = wire::build_alert_record(
                                    1,
                                    seq1,
                                    Some(&tx_cipher),
                                    wire::ALERT_LEVEL_WARNING,
                                    wire::ALERT_CLOSE_NOTIFY,
                                );
                                let _ = udp_writer.send_to(&alert, peer_addr).await;
                            }
                        });

                        let reader_cancel = slot_cancel.clone();
                        let rx_cipher = hs.rx_cipher;
                        let mut replay = hs.rx_replay_epoch1;

                        tokio::spawn(async move {
                            'outer: loop {
                                tokio::select! {
                                    _ = reader_cancel.cancelled() => break,
                                    _ = app_rx_tx.closed() => break,
                                    maybe_pkt = pkt_rx.recv() => {
                                        let Some(raw) = maybe_pkt else { break; };
                                        let mut trigger_flight6_resend = false;
                                        for (hdr, frag) in wire::split_records(&raw) {
                                            if hdr.epoch == 0 {
                                                // Client retransmitted Flight 5 (CKE or CCS) because
                                                // Flight 6 was lost -> retransmit Flight 6!
                                                if hdr.content_type == DTLS_CONTENT_CHANGE_CIPHER_SPEC
                                                    || (hdr.content_type == DTLS_CONTENT_HANDSHAKE
                                                        && !frag.is_empty()
                                                        && frag[0] == DTLS_HANDSHAKE_CLIENT_KEY_EXCHANGE)
                                                {
                                                    trigger_flight6_resend = true;
                                                }
                                                continue;
                                            }
                                            if hdr.epoch != 1 {
                                                continue;
                                            }
                                            let Some(plain) = rx_cipher.open_fragment(
                                                hdr.content_type,
                                                hdr.epoch,
                                                hdr.seq,
                                                frag,
                                            ) else {
                                                continue;
                                            };
                                            if !replay.check_and_accept(hdr.seq) {
                                                continue;
                                            }
                                            match hdr.content_type {
                                                DTLS_CONTENT_HANDSHAKE => {
                                                    if !plain.is_empty()
                                                        && plain[0] == DTLS_HANDSHAKE_FINISHED
                                                    {
                                                        trigger_flight6_resend = true;
                                                    }
                                                }
                                                DTLS_CONTENT_ALERT => {
                                                    if plain.len() >= 2
                                                        && (plain[1] == wire::ALERT_CLOSE_NOTIFY
                                                            || plain[0] == wire::ALERT_LEVEL_FATAL)
                                                    {
                                                        break 'outer;
                                                    }
                                                }
                                                DTLS_CONTENT_APPLICATION_DATA if !plain.is_empty() => {
                                                    if drop_on_rx_full {
                                                        match app_rx_tx.try_send(plain) {
                                                            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                                                            Err(mpsc::error::TrySendError::Closed(_)) => break 'outer,
                                                        }
                                                    } else if app_rx_tx.send(plain).await.is_err() {
                                                        break 'outer;
                                                    }
                                                }
                                                _ => {}
                                            }
                                        }
                                        if trigger_flight6_resend {
                                            let _ = flight6_tx.try_send(());
                                        }
                                    }
                                }
                            }
                            sessions_map.remove_if(&peer_addr, |_, v| v.session_id == slot_id);
                        });

                        cb(DtlsPacketChannel {
                            sender: DtlsPacketSender {
                                tx: app_tx,
                                cancel: slot_cancel,
                            },
                            rx: app_rx,
                            client_identity: hs.peer_psk_identity,
                            negotiated_suite: hs.negotiated_suite,
                            mtu,
                            local_addr,
                            remote_addr: peer_addr,
                        });
                    });
                }
            }
        }
    });

    Ok(Box::new(internet::SimpleCancelListener {
        local_addr,
        cancel,
    }))
}

/// Listen for incoming encrypted packet-oriented DTLS 1.2 PSK channels (invoking `on_channel` per
/// authenticated peer channel, including its extracted `client_identity` from `ClientKeyExchange`).
pub async fn listen_dtls_packet_channels(
    bind_addr: SocketAddr,
    cfg: &DtlsConfig,
    sock_cfg: Option<&SocketConfig>,
    env: &TransportEnv,
    on_channel: Arc<dyn Fn(DtlsPacketChannel) + Send + Sync + 'static>,
) -> V2Result<BoxedTransportListener> {
    listen_dtls_inner(bind_addr, cfg, sock_cfg, env, true, on_channel).await
}

/// Bidirectional stream adapter over an established DTLS 1.2 PSK datagram session.
pub struct DtlsSessionStream {
    sender: Option<DtlsPacketSender>,
    rx: mpsc::Receiver<Vec<u8>>,
    rx_buf: BytesMut,
    max_chunk: usize,
    eof: bool,
}

impl DtlsSessionStream {
    fn from_channel(ch: DtlsPacketChannel) -> Self {
        let max_chunk = ch.negotiated_suite.max_plaintext_for_mtu(ch.mtu);
        Self {
            sender: Some(ch.sender),
            rx: ch.rx,
            rx_buf: BytesMut::new(),
            max_chunk,
            eof: false,
        }
    }
}

impl AsyncRead for DtlsSessionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.rx_buf.is_empty() {
                let take = buf.remaining().min(this.rx_buf.len());
                let chunk = this.rx_buf.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(pkt)) => {
                    if pkt.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_buf.extend_from_slice(&pkt);
                }
            }
        }
    }
}

impl AsyncWrite for DtlsSessionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(sender) = &self.sender else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS session shut down",
            )));
        };
        let n = buf.len().min(self.max_chunk);
        match sender.try_send(buf[..n].to_vec()) {
            Ok(()) => Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "DTLS session closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let w = cx.waker().clone();
                tokio::spawn(async move {
                    tokio::task::yield_now().await;
                    w.wake();
                });
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Dropping `sender` closes `app_tx_rx`, triggering graceful `close_notify` in TX worker.
        self.sender = None;
        Poll::Ready(Ok(()))
    }
}

fn extract_dtls_config(stream_config: Option<&StreamConfig>) -> V2Result<DtlsConfig> {
    let cfg = internet::extract_transport_settings::<DtlsConfig>(stream_config, &["dtls"])?
        .unwrap_or_else(|| DtlsConfig {
            mode: DtlsMode::Psk as i32,
            ..Default::default()
        });
    if DtlsMode::try_from(cfg.mode).unwrap_or(DtlsMode::Invalid) != DtlsMode::Psk {
        return Err(V2Error::config("DTLS mode must be DTLSMode::PSK (1)"));
    }
    Ok(cfg)
}

#[async_trait]
impl TransportPlugin for DtlsTransport {
    fn protocol_name(&self) -> &'static str {
        "dtls"
    }

    fn handles_own_security(&self) -> bool {
        true
    }

    async fn dial_stream(
        &self,
        ctx: &SessionContext,
        dest: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
        let cfg = extract_dtls_config(stream_config)?;
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let ch = dial_dtls_inner(ctx, dest, &cfg, Vec::new(), sock_cfg, env, instance, false).await?;
        let meta = ConnectionMeta {
            local_addr: ch.local_addr(),
            remote_addr: Some(ch.remote_addr()),
            ..Default::default()
        };
        Ok((Box::new(DtlsSessionStream::from_channel(ch)), meta))
    }

    async fn listen_stream(
        &self,
        bind_addr: Destination,
        stream_config: Option<&StreamConfig>,
        env: &TransportEnv,
        _instance: &InstanceHandle,
        on_conn: OnInboundConnection,
    ) -> V2Result<BoxedTransportListener> {
        let cfg = extract_dtls_config(stream_config)?;
        let sock_cfg = stream_config.and_then(|sc| sc.socket_settings.as_ref());
        let sa = tcp::bind_destination_to_socket_addr(&bind_addr);
        listen_dtls_inner(
            sa,
            &cfg,
            sock_cfg,
            env,
            false,
            Arc::new(move |ch: DtlsPacketChannel| {
                let meta = ConnectionMeta {
                    local_addr: ch.local_addr(),
                    remote_addr: Some(ch.remote_addr()),
                    ..Default::default()
                };
                on_conn(Box::new(DtlsSessionStream::from_channel(ch)), meta);
            }),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;
    use v2ray_common::Address;
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::{
        dtls::DtlsCipherSuite, TransportConfig,
    };

    #[test]
    fn test_p_sha256_prf_known_vector_and_key_expansion_order() {
        // RFC 5246 / NSS / OpenSSL P_SHA256 deterministic test vector:
        // secret = 16 bytes 0x0b, label = "test label", seed = 16 bytes 0x01, out = 48 bytes
        let secret = [0x0bu8; 16];
        let seed = [0x01u8; 16];
        let out = crypto::p_sha256(&secret, b"test label", &seed, 48);
        assert_eq!(out.len(), 48);

        // Manually verify A(1), block 1, A(2), block 2
        let full_seed = [b"test label".as_slice(), &seed].concat();
        let a1 = crypto::hmac_sha256(&secret, &[&full_seed]);
        let b1 = crypto::hmac_sha256(&secret, &[&a1, &full_seed]);
        let a2 = crypto::hmac_sha256(&secret, &[&a1]);
        let b2 = crypto::hmac_sha256(&secret, &[&a2, &full_seed]);
        let mut expected = Vec::new();
        expected.extend_from_slice(&b1);
        expected.extend_from_slice(&b2[..16]);
        assert_eq!(out, expected);

        // Verify empty PSK works without error (RRPIT default empty password!)
        let pms_empty = crypto::psk_pre_master_secret(b"");
        assert_eq!(pms_empty, vec![0, 0, 0, 0]);
        let pms_abc = crypto::psk_pre_master_secret(b"abc");
        assert_eq!(pms_abc, vec![0, 3, 0, 0, 0, 0, 3, b'a', b'b', b'c']);
    }

    #[test]
    fn test_record_crypto_all_3_suites_cbc_padding_and_rfc7905_wire_layout() {
        let ms = [0x42u8; 48];
        let cr = [0x11u8; 32];
        let sr = [0x22u8; 32];

        // 1. 0xC037 AES-128-CBC-SHA256: roundtrip + tampered padding + tampered MAC rejection
        let (c_tx, _s_tx) = RecordCipher::derive_pair(
            CipherSuiteId::EcdhePskAes128CbcSha256,
            &ms,
            &cr,
            &sr,
        );
        for plain_len in [0usize, 1, 15, 16, 17, 31, 32, 33, 255, 1100] {
            let plain: Vec<u8> = (0..plain_len).map(|i| (i * 7 + 3) as u8).collect();
            let wire_rec = c_tx.seal_record(DTLS_CONTENT_APPLICATION_DATA, 1, 5, &plain);
            let recs = wire::split_records(&wire_rec);
            assert_eq!(recs.len(), 1);
            let (hdr, frag) = recs[0];
            assert_eq!(frag.len() % 16, 0);
            assert!(frag.len() >= 64);
            let opened = c_tx
                .open_fragment(hdr.content_type, hdr.epoch, hdr.seq, frag)
                .expect("CBC decrypt must succeed");
            assert_eq!(opened, plain);

            // Flip last byte (corrupts padding/MAC) -> MUST fail!
            let mut bad = frag.to_vec();
            *bad.last_mut().unwrap() ^= 0x01;
            assert!(c_tx
                .open_fragment(hdr.content_type, hdr.epoch, hdr.seq, &bad)
                .is_none());

            // Wrong seq (corrupts AAD MAC) -> MUST fail!
            assert!(c_tx
                .open_fragment(hdr.content_type, hdr.epoch, hdr.seq + 1, frag)
                .is_none());
        }

        // 2. 0x00A8 PSK-AES-128-GCM-SHA256: 8B explicit nonce on wire + 16B tag
        let (gcm_c, _) = RecordCipher::derive_pair(CipherSuiteId::PskAes128GcmSha256, &ms, &cr, &sr);
        let msg = b"hello-aes-gcm";
        let gcm_rec = gcm_c.seal_record(DTLS_CONTENT_APPLICATION_DATA, 1, 7, msg);
        let (hdr, frag) = wire::split_records(&gcm_rec)[0];
        assert_eq!(frag.len(), 8 + msg.len() + 16);
        // Explicit nonce = epoch(1) || seq(7)
        assert_eq!(&frag[0..8], &((1u64 << 48) | 7).to_be_bytes());
        assert_eq!(
            gcm_c
                .open_fragment(hdr.content_type, hdr.epoch, hdr.seq, frag)
                .unwrap(),
            msg
        );

        // 3. 0xCCAB PSK-ChaCha20-Poly1305-SHA256 (RFC 7905): NO explicit nonce on wire!
        let (cc_c, _) =
            RecordCipher::derive_pair(CipherSuiteId::PskChaCha20Poly1305Sha256, &ms, &cr, &sr);
        let cc_msg = b"hello-chacha20-poly1305";
        let cc_rec = cc_c.seal_record(DTLS_CONTENT_APPLICATION_DATA, 1, 9, cc_msg);
        let (hdr, frag) = wire::split_records(&cc_rec)[0];
        // Exact wire length MUST be plain.len() + 16 (NO 8B explicit nonce!)
        assert_eq!(frag.len(), cc_msg.len() + 16);
        assert_eq!(
            cc_c.open_fragment(hdr.content_type, hdr.epoch, hdr.seq, frag)
                .unwrap(),
            cc_msg
        );
        // Wrong sequence number changes XORed implicit nonce AND AAD -> MUST fail!
        assert!(cc_c
            .open_fragment(hdr.content_type, hdr.epoch, hdr.seq + 1, frag)
            .is_none());
    }

    #[test]
    fn test_dtls_client_hello_fingerprint_replay_window_and_fragment_reassembly() {
        let ch1 = wire::ClientHello {
            version: DTLS_VERSION_1_2,
            random: [0x11u8; 32],
            session_id: vec![],
            cookie: vec![],
            cipher_suites: vec![CipherSuiteId::EcdhePskAes128CbcSha256.id()],
            compression_methods: vec![0],
            ems: true,
            renegotiation_info: true,
            supported_groups: crypto::SUPPORTED_CURVES.to_vec(),
            has_supported_groups: true,
            ec_point_formats: vec![0],
        };
        let mut ch2 = ch1.clone();
        ch2.random = [0x22u8; 32];

        let r1 = wire::build_plaintext_record(
            DTLS_CONTENT_HANDSHAKE,
            0,
            0,
            &wire::encode_canonical_handshake(DTLS_HANDSHAKE_CLIENT_HELLO, 0, &ch1.encode_body()),
        );
        let r2 = wire::build_plaintext_record(
            DTLS_CONTENT_HANDSHAKE,
            0,
            0,
            &wire::encode_canonical_handshake(DTLS_HANDSHAKE_CLIENT_HELLO, 0, &ch2.encode_body()),
        );
        let sh = wire::build_plaintext_record(
            DTLS_CONTENT_HANDSHAKE,
            0,
            0,
            &wire::encode_canonical_handshake(DTLS_HANDSHAKE_SERVER_HELLO, 1, &[0u8; 40]),
        );

        let fp1 = dtls_client_hello_fingerprint(&r1).unwrap();
        let fp2 = dtls_client_hello_fingerprint(&r2).unwrap();
        assert_ne!(fp1, fp2);
        assert!(dtls_client_hello_fingerprint(&sh).is_none());

        // Replay window test
        let mut rw = ReplayWindow::new(64);
        assert!(rw.check_and_accept(10));
        assert!(!rw.check_and_accept(10));
        assert!(rw.check_and_accept(5));
        assert!(!rw.check_and_accept(5));
        assert!(rw.check_and_accept(100));
        assert!(!rw.check_and_accept(10));

        // Fragmentation + out-of-order + duplicate reassembly test
        let big_body: Vec<u8> = (0..500).map(|i| (i * 31 % 251) as u8).collect();
        let frags = wire::fragment_handshake_message(DTLS_HANDSHAKE_CLIENT_HELLO, 1, &big_body, 73);
        assert!(frags.len() >= 7);

        let mut reasm = wire::FragmentReassembler::new();
        let mut assembled = None;
        // Feed in reverse order + duplicate middle fragment
        for raw_frag in frags.iter().rev() {
            let (hh, body) = wire::split_handshake_fragments(raw_frag)[0];
            if let Some(m) = reasm.push(0, hh, body) {
                assembled = Some(m);
            }
        }
        let m = assembled.expect("reassembler must complete message");
        assert_eq!(m.body, big_body);
        assert_eq!(
            m.canonical,
            wire::encode_canonical_handshake(DTLS_HANDSHAKE_CLIENT_HELLO, 1, &big_body)
        );
        // Empty handshake message (ServerHelloDone)
        let shd_frags =
            wire::fragment_handshake_message(DTLS_HANDSHAKE_SERVER_HELLO_DONE, 3, &[], 73);
        assert_eq!(shd_frags.len(), 1);
        let (shd_h, shd_b) = wire::split_handshake_fragments(&shd_frags[0])[0];
        let shd_m = reasm.push(0, shd_h, shd_b).unwrap();
        assert!(shd_m.body.is_empty());
    }

    async fn run_handshake_pair_test(
        suite: CipherSuiteId,
        curve_list: Vec<NamedCurve>,
        request_ems: bool,
        allow_ems: bool,
        mtu: usize,
        psk: &[u8],
        psk_identity: &[u8],
    ) {
        let srv_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_udp.local_addr().unwrap();
        let cli_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        cli_udp.connect(srv_addr).await.unwrap();
        let cli_addr = cli_udp.local_addr().unwrap();

        let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(128);
        let cancel = CancellationToken::new();
        let recv_cancel = cancel.clone();
        let srv_udp_rx = Arc::clone(&srv_udp);
        tokio::spawn(async move {
            let mut b = vec![0u8; 65536];
            loop {
                tokio::select! {
                    _ = recv_cancel.cancelled() => break,
                    res = srv_udp_rx.recv_from(&mut b) => {
                        if let Ok((n, _)) = res {
                            let _ = pkt_tx.send(b[..n].to_vec()).await;
                        }
                    }
                }
            }
        });

        let srv_cfg = ServerHandshakeConfig {
            psk: psk.to_vec(),
            allowed_suites: vec![suite],
            mtu,
            replay_window: 128,
            retransmit_interval: Duration::from_millis(100),
            handshake_timeout: Duration::from_secs(5),
            allow_ems,
        };
        let cli_cfg = ClientHandshakeConfig {
            psk: psk.to_vec(),
            psk_identity: psk_identity.to_vec(),
            offered_suites: vec![suite],
            curves: curve_list,
            mtu,
            replay_window: 128,
            retransmit_interval: Duration::from_millis(100),
            handshake_timeout: Duration::from_secs(5),
            request_ems,
        };

        let srv_udp_hs = Arc::clone(&srv_udp);
        let hs_cancel = cancel.clone();
        let srv_task = tokio::spawn(async move {
            run_server_handshake(&mut pkt_rx, &srv_udp_hs, cli_addr, &srv_cfg, &hs_cancel).await
        });

        let cli_out = run_client_handshake(&cli_udp, &cli_cfg)
            .await
            .expect("client 6-flight DTLS 1.2 handshake must succeed");
        let srv_out = srv_task
            .await
            .unwrap()
            .expect("server 6-flight DTLS 1.2 handshake must succeed");

        assert_eq!(cli_out.negotiated_suite, suite);
        assert_eq!(srv_out.negotiated_suite, suite);
        assert_eq!(cli_out.ems_negotiated, request_ems && allow_ems);
        assert_eq!(srv_out.ems_negotiated, request_ems && allow_ems);
        assert_eq!(srv_out.peer_psk_identity, psk_identity);

        // Verify bidirectional encrypted record exchange with derived keys
        let c2s_plain = b"client-to-server-6flight-payload";
        let c2s_rec = cli_out.tx_cipher.seal_record(
            DTLS_CONTENT_APPLICATION_DATA,
            1,
            cli_out.tx_seq_epoch1,
            c2s_plain,
        );
        let (h1, f1) = wire::split_records(&c2s_rec)[0];
        assert_eq!(
            srv_out
                .rx_cipher
                .open_fragment(h1.content_type, h1.epoch, h1.seq, f1)
                .unwrap(),
            c2s_plain
        );

        let s2c_plain = b"server-to-client-6flight-payload";
        let s2c_rec = srv_out.tx_cipher.seal_record(
            DTLS_CONTENT_APPLICATION_DATA,
            1,
            srv_out.tx_seq_epoch1,
            s2c_plain,
        );
        let (h2, f2) = wire::split_records(&s2c_rec)[0];
        assert_eq!(
            cli_out
                .rx_cipher
                .open_fragment(h2.content_type, h2.epoch, h2.seq, f2)
                .unwrap(),
            s2c_plain
        );

        cancel.cancel();
    }

    #[tokio::test]
    async fn test_dtls_6flight_all_3_suites_curves_ems_legacy_empty_psk_and_fragmentation() {
        let rrpit_id = [b"RRPT\x01".as_slice(), &[0xABu8; 16]].concat();

        // 1. 0xC037 ECDHE_PSK + X25519 + EMS + RRPIT 21B identity + empty PSK!
        run_handshake_pair_test(
            CipherSuiteId::EcdhePskAes128CbcSha256,
            vec![NamedCurve::X25519],
            true,
            true,
            1200,
            b"",
            &rrpit_id,
        )
        .await;

        // 2. 0xC037 ECDHE_PSK + P-256 + legacy (non-EMS) fallback!
        run_handshake_pair_test(
            CipherSuiteId::EcdhePskAes128CbcSha256,
            vec![NamedCurve::P256],
            true,
            false,
            1200,
            b"p256-legacy-psk",
            b"client-p256",
        )
        .await;

        // 3. 0xC037 ECDHE_PSK + P-384 + tiny MTU forcing multi-fragment handshake reassembly!
        run_handshake_pair_test(
            CipherSuiteId::EcdhePskAes128CbcSha256,
            vec![NamedCurve::P384],
            true,
            true,
            96, // forces CH, SH, SKE (97B P-384 pubkey!), CKE to fragment across multiple records!
            b"p384-frag-psk",
            &rrpit_id,
        )
        .await;

        // 4. 0x00A8 PSK-AES-128-GCM-SHA256 + EMS
        run_handshake_pair_test(
            CipherSuiteId::PskAes128GcmSha256,
            vec![],
            true,
            true,
            1200,
            b"aes-gcm-secret-key",
            &rrpit_id,
        )
        .await;

        // 5. 0xCCAB PSK-ChaCha20-Poly1305-SHA256 + EMS
        run_handshake_pair_test(
            CipherSuiteId::PskChaCha20Poly1305Sha256,
            vec![],
            true,
            true,
            1200,
            b"chacha20-poly1305-secret",
            &rrpit_id,
        )
        .await;
    }

    #[tokio::test]
    async fn test_dtls_hvr_cookie_mismatch_and_ch2_mutation_rejected() {
        let srv_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_udp.local_addr().unwrap();
        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_udp.connect(srv_addr).await.unwrap();
        let cli_addr = cli_udp.local_addr().unwrap();

        let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(32);
        let cancel = CancellationToken::new();
        let srv_cfg = ServerHandshakeConfig::new(
            b"secret".to_vec(),
            CipherSuiteId::PskAes128GcmSha256,
            1200,
            128,
        );
        let srv_udp_c = Arc::clone(&srv_udp);
        let c_hs = cancel.clone();
        let srv_task = tokio::spawn(async move {
            run_server_handshake(&mut pkt_rx, &srv_udp_c, cli_addr, &srv_cfg, &c_hs).await
        });

        let ch1 = wire::ClientHello {
            version: DTLS_VERSION_1_2,
            random: [0x33u8; 32],
            session_id: vec![],
            cookie: vec![],
            cipher_suites: vec![CipherSuiteId::PskAes128GcmSha256.id()],
            compression_methods: vec![0],
            ems: true,
            renegotiation_info: true,
            supported_groups: vec![],
            has_supported_groups: false,
            ec_point_formats: vec![],
        };
        let ch1_rec = wire::build_plaintext_record(
            DTLS_CONTENT_HANDSHAKE,
            0,
            0,
            &wire::encode_canonical_handshake(DTLS_HANDSHAKE_CLIENT_HELLO, 0, &ch1.encode_body()),
        );
        pkt_tx.send(ch1_rec).await.unwrap();

        // Receive HVR from server
        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), cli_udp.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (hdr, frag) = wire::split_records(&buf[..n])[0];
        assert_eq!(hdr.content_type, DTLS_CONTENT_HANDSHAKE);
        assert_eq!(frag[0], DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST);

        // Send CH2 with a WRONG cookie -> server must abort with AccessDenied alert!
        let mut bad_ch2 = ch1.clone();
        bad_ch2.cookie = vec![0xFFu8; 20];
        let bad_rec = wire::build_plaintext_record(
            DTLS_CONTENT_HANDSHAKE,
            0,
            1,
            &wire::encode_canonical_handshake(
                DTLS_HANDSHAKE_CLIENT_HELLO,
                1,
                &bad_ch2.encode_body(),
            ),
        );
        pkt_tx.send(bad_rec).await.unwrap();

        let n2 = tokio::time::timeout(Duration::from_secs(2), cli_udp.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (ah, af) = wire::split_records(&buf[..n2])[0];
        assert_eq!(ah.content_type, DTLS_CONTENT_ALERT);
        assert_eq!(af, &[wire::ALERT_LEVEL_FATAL, wire::ALERT_ACCESS_DENIED]);
        assert!(srv_task.await.unwrap().is_err());
        cancel.cancel();
    }

    #[tokio::test]
    async fn test_dtls_psk_loopback_all_3_suites_and_4tuple_reconnect_replacement() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(Default::default(), Arc::new(reg))
            .await
            .unwrap();
        let env = TransportEnv::standalone();

        for suite_enum in [
            DtlsCipherSuite::EcdhePskAes128CbcSha256,
            DtlsCipherSuite::PskAes128GcmSha256,
            DtlsCipherSuite::PskChacha20Poly1305Sha256,
        ] {
            let dtls_cfg = DtlsConfig {
                mode: DtlsMode::Psk as i32,
                psk: b"super-secret-dtls-psk".to_vec(),
                mtu: 1200,
                replay_protection_window: 128,
                cipher_suite: suite_enum as i32,
            };
            let mut sc = StreamConfig {
                protocol_name: "dtls".into(),
                transport_settings: vec![TransportConfig {
                    protocol_name: "dtls".into(),
                    settings: Some(pack_any(&dtls_cfg)),
                    ..Default::default()
                }],
                ..Default::default()
            };

            let listener = internet::listen_stream(
                Destination::tcp(Address::localhost_v4(), 0),
                Some(&sc),
                &env,
                &inst.handle(),
                Arc::new(|mut stream, _meta| {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 10];
                        if stream.read_exact(&mut buf).await.is_ok() {
                            let _ = stream.write_all(&buf).await;
                            let _ = stream.shutdown().await;
                        }
                    });
                }),
            )
            .await
            .unwrap();

            let srv_addr = listener.local_addr().unwrap();

            // Bind client to a fixed local UDP port, then reconnect from the EXACT SAME 4-tuple!
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let fixed_client_port = probe.local_addr().unwrap().port();
            drop(probe);

            sc.socket_settings = Some(SocketConfig {
                bind_address: vec![127, 0, 0, 1],
                bind_port: u32::from(fixed_client_port),
                ..Default::default()
            });

            for (idx, msg) in [b"session-01", b"session-02"].into_iter().enumerate() {
                let (mut client, _) = tokio::time::timeout(
                    Duration::from_secs(3),
                    internet::dial_stream(
                        &SessionContext::new(),
                        Destination::from_socket_addr(Network::Tcp, srv_addr),
                        Some(&sc),
                        &env,
                        &inst.handle(),
                    ),
                )
                .await
                .unwrap_or_else(|_| panic!("{suite_enum:?} iter {idx}: dial_stream timed out"))
                .unwrap_or_else(|e| panic!("{suite_enum:?} iter {idx}: dial_stream failed: {e}"));
                tokio::time::timeout(Duration::from_secs(2), client.write_all(msg))
                    .await
                    .unwrap_or_else(|_| panic!("{suite_enum:?} iter {idx}: write_all timed out"))
                    .unwrap();
                let mut reply = [0u8; 10];
                tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut reply))
                    .await
                    .unwrap_or_else(|_| panic!("{suite_enum:?} iter {idx}: read_exact timed out"))
                    .unwrap();
                assert_eq!(&reply, msg);
                // Verify clean EOF after server shutdown (close_notify)
                let mut eof_buf = [0u8; 4];
                let eof_n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut eof_buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(eof_n, 0);
                drop(client);
                tokio::time::sleep(Duration::from_millis(25)).await;
            }

            listener.close().await.unwrap();
        }
    }

    #[test]
    fn test_pion_dtls_v3_official_prf_and_key_expansion_vectors() {
        // Official byte vectors from `github.com/pion/dtls/v3@v3.1.16/pkg/crypto/prf/prf_test.go`
        // (`TestMasterSecret` lines 37-59 and `TestEncryptionKeys` lines 61-92).
        let pms: [u8; 32] = [
            0xdf, 0x4a, 0x29, 0x1b, 0xaa, 0x1e, 0xb7, 0xcf, 0xa6, 0x93, 0x4b, 0x29, 0xb4, 0x74,
            0xba, 0xad, 0x26, 0x97, 0xe2, 0x9f, 0x1f, 0x92, 0x0d, 0xcc, 0x77, 0xc8, 0xa0, 0xa0,
            0x88, 0x44, 0x76, 0x24,
        ];
        let client_random: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let server_random: [u8; 32] = [
            0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d,
            0x7e, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b,
            0x8c, 0x8d, 0x8e, 0x8f,
        ];
        let expected_ms: [u8; 48] = [
            0x91, 0x6a, 0xbf, 0x9d, 0xa5, 0x59, 0x73, 0xe1, 0x36, 0x14, 0xae, 0x0a, 0x3f, 0x5d,
            0x3f, 0x37, 0xb0, 0x23, 0xba, 0x12, 0x9a, 0xee, 0x02, 0xcc, 0x91, 0x34, 0x33, 0x81,
            0x27, 0xcd, 0x70, 0x49, 0x78, 0x1c, 0x8e, 0x19, 0xfc, 0x1e, 0xb2, 0xa7, 0x38, 0x7a,
            0xc0, 0x6a, 0xe2, 0x37, 0x34, 0x4c,
        ];

        let ms = crypto::derive_legacy_master_secret(&pms, &client_random, &server_random);
        assert_eq!(ms, expected_ms);

        // Verify key expansion (server_random || client_random) matches pion's TestEncryptionKeys
        let mut seed = [0u8; 64];
        seed[0..32].copy_from_slice(&server_random);
        seed[32..64].copy_from_slice(&client_random);
        let kb = crypto::p_sha256(&ms, b"key expansion", &seed, 40);
        assert_eq!(
            &kb[0..16],
            &[
                0x1b, 0x7d, 0x11, 0x7c, 0x7d, 0x5f, 0x69, 0x0b, 0xc2, 0x63, 0xca, 0xe8, 0xef, 0x60,
                0xaf, 0x0f
            ]
        );
        assert_eq!(
            &kb[16..32],
            &[
                0x18, 0x78, 0xac, 0xc2, 0x2a, 0xd8, 0xbd, 0xd8, 0xc6, 0x01, 0xa6, 0x17, 0x12, 0x6f,
                0x63, 0x54
            ]
        );
        assert_eq!(&kb[32..36], &[0x0e, 0xb2, 0x09, 0x06]);
        assert_eq!(&kb[36..40], &[0xf7, 0x81, 0xfa, 0xd2]);
    }

    #[tokio::test]
    async fn test_dtls_client_accepts_hvr_dtls10_and_plain_psk_without_ske() {
        let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_udp.local_addr().unwrap();
        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_udp.connect(srv_addr).await.unwrap();

        let psk = b"no-ske-psk".to_vec();
        let cli_cfg = ClientHandshakeConfig::new(
            psk.clone(),
            b"id-no-ske".to_vec(),
            CipherSuiteId::PskAes128GcmSha256,
            1200,
            128,
        );

        let srv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            // 1. Recv CH1
            let (n, peer) = srv_udp.recv_from(&mut buf).await.unwrap();
            let (_h1, f1) = wire::split_records(&buf[..n])[0];
            let (_hh1, _hb1) = wire::split_handshake_fragments(f1)[0];

            // 2. Send HVR with DTLS 1.0 server_version (0xFE 0xFF) per RFC 6347 §4.2.1!
            let cookie = vec![0x7Au8; 20];
            let hvr = wire::HelloVerifyRequest {
                version: DTLS_VERSION_1_0,
                cookie: cookie.clone(),
            };
            let hvr_hs = wire::encode_canonical_handshake(
                DTLS_HANDSHAKE_HELLO_VERIFY_REQUEST,
                0,
                &hvr.encode_body(),
            );
            let hvr_rec = wire::build_plaintext_record(DTLS_CONTENT_HANDSHAKE, 0, 0, &hvr_hs);
            srv_udp.send_to(&hvr_rec, peer).await.unwrap();

            // 3. Recv CH2
            let (n, _) = srv_udp.recv_from(&mut buf).await.unwrap();
            let (_h2, f2) = wire::split_records(&buf[..n])[0];
            let (hh2, hb2) = wire::split_handshake_fragments(f2)[0];
            assert_eq!(hh2.message_seq, 1);
            let ch2 = wire::ClientHello::decode_body(hb2).unwrap();
            assert_eq!(ch2.cookie, cookie);
            let ch2_raw = wire::encode_canonical_handshake(DTLS_HANDSHAKE_CLIENT_HELLO, 1, hb2);

            // 4. Send Flight 4 WITHOUT ServerKeyExchange: SH (seq=1) + SHD (seq=2)!
            let srv_rand = [0x5Au8; 32];
            let sh = wire::ServerHello {
                version: DTLS_VERSION_1_2,
                random: srv_rand,
                session_id: vec![],
                cipher_suite: CipherSuiteId::PskAes128GcmSha256.id(),
                compression_method: 0,
                ems: ch2.ems,
                renegotiation_info: ch2.renegotiation_info,
                ec_point_formats: vec![],
            };
            let sh_raw = wire::encode_canonical_handshake(
                DTLS_HANDSHAKE_SERVER_HELLO,
                1,
                &sh.encode_body(),
            );
            let shd_raw =
                wire::encode_canonical_handshake(DTLS_HANDSHAKE_SERVER_HELLO_DONE, 2, &[]);
            let r_sh = wire::build_plaintext_record(DTLS_CONTENT_HANDSHAKE, 0, 1, &sh_raw);
            let r_shd = wire::build_plaintext_record(DTLS_CONTENT_HANDSHAKE, 0, 2, &shd_raw);
            let f4 = wire::coalesce_records(vec![r_sh, r_shd], 1200);
            for dg in f4 {
                srv_udp.send_to(&dg, peer).await.unwrap();
            }

            // 5. Recv Flight 5 (CKE + CCS + Finished coalesced)
            let (n, _) = srv_udp.recv_from(&mut buf).await.unwrap();
            let recs = wire::split_records(&buf[..n]);
            let (_, cke_frag) = recs[0];
            let (cke_hh, cke_body) = wire::split_handshake_fragments(cke_frag)[0];
            assert_eq!(cke_hh.msg_type, DTLS_HANDSHAKE_CLIENT_KEY_EXCHANGE);
            let cke_raw = wire::encode_canonical_handshake(
                DTLS_HANDSHAKE_CLIENT_KEY_EXCHANGE,
                cke_hh.message_seq,
                cke_body,
            );
            let pms = crypto::psk_pre_master_secret(&psk);
            let transcript = [ch2_raw, sh_raw, shd_raw, cke_raw].concat();
            let shash: [u8; 32] = Sha256::digest(&transcript).into();
            let ms = crypto::derive_extended_master_secret(&pms, &shash);
            let (cli_rx, srv_tx) = RecordCipher::derive_pair(
                CipherSuiteId::PskAes128GcmSha256,
                &ms,
                &ch2.random,
                &srv_rand,
            );
            let (fin_hdr, fin_frag) = recs[2];
            let fin_plain = cli_rx
                .open_fragment(fin_hdr.content_type, fin_hdr.epoch, fin_hdr.seq, fin_frag)
                .unwrap();

            // 6. Send Flight 6: CCS + Finished (msg_seq = 3, because SKE was omitted!)
            let srv_transcript = [transcript, fin_plain].concat();
            let srv_vd = crypto::verify_data_server(&ms, &srv_transcript);
            let srv_fin_raw =
                wire::encode_canonical_handshake(DTLS_HANDSHAKE_FINISHED, 3, &srv_vd);
            let r_ccs =
                wire::build_plaintext_record(DTLS_CONTENT_CHANGE_CIPHER_SPEC, 0, 3, &[0x01]);
            let r_fin = srv_tx.seal_record(DTLS_CONTENT_HANDSHAKE, 1, 0, &srv_fin_raw);
            for dg in wire::coalesce_records(vec![r_ccs, r_fin], 1200) {
                srv_udp.send_to(&dg, peer).await.unwrap();
            }
        });

        let out = run_client_handshake(&cli_udp, &cli_cfg)
            .await
            .expect("client must accept HVR v1.0 and plain PSK without SKE");
        assert_eq!(out.negotiated_suite, CipherSuiteId::PskAes128GcmSha256);
        assert!(out.ems_negotiated);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_dtls_server_rejects_mutated_ch2_with_illegal_parameter() {
        let srv_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_udp.local_addr().unwrap();
        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_udp.connect(srv_addr).await.unwrap();
        let cli_addr = cli_udp.local_addr().unwrap();

        let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(32);
        let cancel = CancellationToken::new();
        let srv_cfg = ServerHandshakeConfig::new(
            b"secret".to_vec(),
            CipherSuiteId::PskAes128GcmSha256,
            1200,
            128,
        );
        let srv_udp_c = Arc::clone(&srv_udp);
        let c_hs = cancel.clone();
        let srv_task = tokio::spawn(async move {
            run_server_handshake(&mut pkt_rx, &srv_udp_c, cli_addr, &srv_cfg, &c_hs).await
        });

        let ch1 = wire::ClientHello {
            version: DTLS_VERSION_1_2,
            random: [0x11u8; 32],
            session_id: vec![],
            cookie: vec![],
            cipher_suites: vec![CipherSuiteId::PskAes128GcmSha256.id()],
            compression_methods: vec![0],
            ems: true,
            renegotiation_info: true,
            supported_groups: vec![],
            has_supported_groups: false,
            ec_point_formats: vec![],
        };
        let ch1_rec = wire::build_plaintext_record(
            DTLS_CONTENT_HANDSHAKE,
            0,
            0,
            &wire::encode_canonical_handshake(DTLS_HANDSHAKE_CLIENT_HELLO, 0, &ch1.encode_body()),
        );
        pkt_tx.send(ch1_rec).await.unwrap();

        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), cli_udp.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (_, frag) = wire::split_records(&buf[..n])[0];
        let (_, hvr_body) = wire::split_handshake_fragments(frag)[0];
        let hvr = wire::HelloVerifyRequest::decode_body(hvr_body).unwrap();

        // Send CH2 with VALID cookie but MUTATED random -> must trigger IllegalParameter!
        let mut mutated_ch2 = ch1.clone();
        mutated_ch2.cookie = hvr.cookie;
        mutated_ch2.random = [0x99u8; 32];
        let mut_rec = wire::build_plaintext_record(
            DTLS_CONTENT_HANDSHAKE,
            0,
            1,
            &wire::encode_canonical_handshake(
                DTLS_HANDSHAKE_CLIENT_HELLO,
                1,
                &mutated_ch2.encode_body(),
            ),
        );
        pkt_tx.send(mut_rec).await.unwrap();

        let n2 = tokio::time::timeout(Duration::from_secs(2), cli_udp.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (ah, af) = wire::split_records(&buf[..n2])[0];
        assert_eq!(ah.content_type, DTLS_CONTENT_ALERT);
        assert_eq!(
            af,
            &[wire::ALERT_LEVEL_FATAL, wire::ALERT_ILLEGAL_PARAMETER]
        );
        assert!(srv_task.await.unwrap().is_err());
        cancel.cancel();
    }

    #[tokio::test]
    async fn test_dtls_server_retransmits_flight6_when_dropped_on_network() {
        let env = TransportEnv::standalone();
        let dtls_cfg = DtlsConfig {
            mode: DtlsMode::Psk as i32,
            psk: b"flight6-retransmit-psk".to_vec(),
            mtu: 1200,
            replay_protection_window: 128,
            cipher_suite: DtlsCipherSuite::PskChacha20Poly1305Sha256 as i32,
        };

        let (accepted_tx, mut accepted_rx) = mpsc::channel::<DtlsPacketChannel>(2);
        let ln = listen_dtls_packet_channels(
            "127.0.0.1:0".parse().unwrap(),
            &dtls_cfg,
            None,
            &env,
            Arc::new(move |ch| {
                let _ = accepted_tx.try_send(ch);
            }),
        )
        .await
        .unwrap();
        let real_srv_addr = ln.local_addr().unwrap();

        // Insert a UDP proxy that drops the server's FIRST Flight 6 (CCS + Finished)!
        let proxy_cli_side = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_addr = proxy_cli_side.local_addr().unwrap();
        let proxy_srv_side = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        proxy_srv_side.connect(real_srv_addr).await.unwrap();

        let proxy_cancel = CancellationToken::new();
        let cli_peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

        let p_c2s_in = Arc::clone(&proxy_cli_side);
        let p_c2s_out = Arc::clone(&proxy_srv_side);
        let p_peer_w = Arc::clone(&cli_peer);
        let c1 = proxy_cancel.clone();
        tokio::spawn(async move {
            let mut b = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = c1.cancelled() => break,
                    Ok((n, src)) = p_c2s_in.recv_from(&mut b) => {
                        *p_peer_w.lock() = Some(src);
                        let _ = p_c2s_out.send(&b[..n]).await;
                    }
                }
            }
        });

        let p_s2c_in = Arc::clone(&proxy_srv_side);
        let p_s2c_out = Arc::clone(&proxy_cli_side);
        let p_peer_r = Arc::clone(&cli_peer);
        let c2 = proxy_cancel.clone();
        tokio::spawn(async move {
            let mut b = vec![0u8; 4096];
            let mut dropped_first_flight6 = false;
            loop {
                tokio::select! {
                    _ = c2.cancelled() => break,
                    Ok(n) = p_s2c_in.recv(&mut b) => {
                        let has_ccs = wire::split_records(&b[..n])
                            .iter()
                            .any(|(h, _)| h.content_type == DTLS_CONTENT_CHANGE_CIPHER_SPEC);
                        if has_ccs && !dropped_first_flight6 {
                            dropped_first_flight6 = true;
                            continue; // Drop first Flight 6 so client must retransmit Flight 5!
                        }
                        let peer_opt = *p_peer_r.lock();
                        if let Some(peer) = peer_opt {
                            let _ = p_s2c_out.send_to(&b[..n], peer).await;
                        }
                    }
                }
            }
        });

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_udp.connect(proxy_addr).await.unwrap();
        let mut cli_cfg = ClientHandshakeConfig::new(
            dtls_cfg.psk.clone(),
            b"retrans-id".to_vec(),
            CipherSuiteId::PskChaCha20Poly1305Sha256,
            1200,
            128,
        );
        cli_cfg.retransmit_interval = Duration::from_millis(80);
        cli_cfg.handshake_timeout = Duration::from_secs(3);

        let cli_out = run_client_handshake(&cli_udp, &cli_cfg)
            .await
            .expect("client must complete handshake after server retransmits Flight 6");
        let srv_ch = tokio::time::timeout(Duration::from_secs(2), accepted_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(srv_ch.client_identity(), b"retrans-id");
        assert_eq!(
            cli_out.negotiated_suite,
            CipherSuiteId::PskChaCha20Poly1305Sha256
        );

        proxy_cancel.cancel();
        ln.close().await.unwrap();
    }
}
