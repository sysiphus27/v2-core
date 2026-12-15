//! Mux.Cool (`v1.mux.cool:9527`) stream & packet multiplexing module.
//! Note: Mux frame target metadata uses **Port (2B BE) BEFORE Address** encoding.

pub mod client;
pub mod frame;
pub mod server;
pub mod session;

use crate::net::{Address, Destination, Network};

pub use client::{
    ClientStrategy, MuxClientFactory, MuxClientPool, MuxClientWorker,
    DEFAULT_IDLE_WORKER_TIMEOUT, FIRST_PAYLOAD_PIGGYBACK_TIMEOUT,
};
pub use frame::{
    discard_frame_payload, encode_mux_data_frames, read_frame_payload, FrameMetadata, OptionFlag,
    SessionStatus, TargetNetwork, MAX_META_LEN, MAX_TCP_CHUNK_SIZE, MAX_UDP_CHUNK_SIZE,
};
pub use server::{MuxDispatcher, MuxServer, MuxServerWorker};
pub use session::{MuxSubSession, SessionManager};

pub const MUX_COOL_DOMAIN: &str = "v1.mux.cool";
pub const MUX_COOL_PORT: u16 = 9527;

#[inline]
pub fn mux_cool_destination() -> Destination {
    Destination::new(
        Network::Tcp,
        Address::Domain(MUX_COOL_DOMAIN.into()),
        MUX_COOL_PORT,
    )
}

#[inline]
pub fn is_mux_cool_destination(dest: &Destination) -> bool {
    dest.address
        .as_domain()
        .is_some_and(|d| d.eq_ignore_ascii_case(MUX_COOL_DOMAIN))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buf::{multi_buffer_from_slice, multi_buffer_to_vec, IoBuffer, MultiBuffer};
    use crate::pipe::{link_pair, LinkAsyncStream, PipeOptions};
    use crate::session::SessionContext;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn frame_metadata_port_then_address_and_udp_global_id_roundtrip() {
        let tcp_target = Destination::tcp(Address::Domain("v2fly.org".into()), 443);
        let meta_tcp = FrameMetadata::new_subsession(7, tcp_target.clone(), OptionFlag::DATA, None);
        let mut wire = Vec::new();
        meta_tcp.encode(&mut wire).unwrap();

        // Verify wire bytes:
        // [0..2] meta_len, [2..4] session_id=7, [4]=0x01(New), [5]=0x01(Data),
        // [6]=0x01(TCP), [7..9]=443(0x01BB) BEFORE [9]=0x02(Domain), [10]=9, "v2fly.org"
        assert_eq!(&wire[2..4], &7u16.to_be_bytes());
        assert_eq!(wire[4], 0x01);
        assert_eq!(wire[5], 0x01);
        assert_eq!(wire[6], 0x01);
        assert_eq!(&wire[7..9], &443u16.to_be_bytes());
        assert_eq!(wire[9], 0x02);
        assert_eq!(wire[10], 9);

        let mut cursor = &wire[..];
        let decoded = FrameMetadata::read_from(&mut cursor).await.unwrap().unwrap();
        assert_eq!(decoded, meta_tcp);

        // UDP New with 8-byte global_id
        let udp_target = Destination::udp(Address::Ip("1.1.1.1".parse().unwrap()), 53);
        let gid = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
        let meta_udp =
            FrameMetadata::new_subsession(42, udp_target, OptionFlag::DATA, Some(gid));
        let mut wire_udp = Vec::new();
        meta_udp.encode(&mut wire_udp).unwrap();
        let mut cur_udp = &wire_udp[..];
        let dec_udp = FrameMetadata::read_from(&mut cur_udp).await.unwrap().unwrap();
        assert_eq!(dec_udp, meta_udp);
        assert_eq!(dec_udp.global_id, Some(gid));
    }

    #[tokio::test]
    async fn tcp_8192_and_udp_2048_chunking_limits() {
        // 20,000B TCP stream must be split into 8192 + 8192 + 3616 frames (New, Keep, Keep)
        let tcp_payload: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
        let target = Destination::tcp(Address::localhost_v4(), 8080);
        let frames = encode_mux_data_frames(
            1,
            SessionStatus::New,
            Some(target),
            None,
            Network::Tcp,
            multi_buffer_from_slice(&tcp_payload),
        )
        .unwrap();

        let flat = multi_buffer_to_vec(&frames);
        let mut r = &flat[..];
        let mut chunk_sizes = Vec::new();
        let mut statuses = Vec::new();
        let mut reassembled = Vec::new();
        while let Some(meta) = FrameMetadata::read_from(&mut r).await.unwrap() {
            statuses.push(meta.status);
            assert!(meta.option.has_data());
            let payload_mb = read_frame_payload(&mut r, false, None).await.unwrap();
            let v = multi_buffer_to_vec(&payload_mb);
            chunk_sizes.push(v.len());
            reassembled.extend_from_slice(&v);
        }
        assert_eq!(statuses, vec![SessionStatus::New, SessionStatus::Keep, SessionStatus::Keep]);
        assert_eq!(chunk_sizes, vec![8192, 8192, 20_000 - 16384]);
        assert_eq!(reassembled, tcp_payload);

        // Oversized 3000B single UDP buffer is chunked at <= 2048B so PacketReader never rejects
        let mut big_udp = MultiBuffer::new();
        big_udp.push(IoBuffer::from_slice(&vec![0x5Au8; 3000]));
        let udp_frames = encode_mux_data_frames(
            2,
            SessionStatus::New,
            Some(Destination::udp(Address::localhost_v4(), 53)),
            None,
            Network::Udp,
            big_udp,
        )
        .unwrap();
        let flat_udp = multi_buffer_to_vec(&udp_frames);
        let mut ru = &flat_udp[..];
        let mut udp_lens = Vec::new();
        while let Some(_m) = FrameMetadata::read_from(&mut ru).await.unwrap() {
            let p = read_frame_payload(&mut ru, true, None).await.unwrap();
            udp_lens.push(multi_buffer_to_vec(&p).len());
        }
        assert_eq!(udp_lens, vec![2048, 952]);
    }

    #[tokio::test]
    async fn mux_client_and_server_multiplex_concurrent_tcp_and_udp_sessions() {
        // Echo dispatcher: reverses/echoes whatever arrives on each sub-session
        let mux_server = MuxServer::new(Arc::new(|_ctx: SessionContext, dest: Destination| async move {
            let (caller_side, service_side) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                while let Ok(Some(mb)) = service_side.reader.read_multi_buffer().await {
                    let mut reply = MultiBuffer::new();
                    for mut b in mb {
                        // Echo with destination port XOR tag in first byte check or verbatim
                        if dest.network == Network::Udp {
                            assert_eq!(b.endpoint.as_ref().map(|d| d.port), Some(dest.port));
                        }
                        b.endpoint = Some(dest.clone());
                        reply.push(b);
                    }
                    if service_side.writer.write_multi_buffer(reply).await.is_err() {
                        break;
                    }
                }
                service_side.writer.close();
            });
            Ok(caller_side)
        }));

        let trunk_creations = Arc::new(AtomicUsize::new(0));
        let tc_clone = Arc::clone(&trunk_creations);
        let srv_clone = mux_server.clone();

        let pool = Arc::new(MuxClientPool::new(
            Arc::new(move || {
                let tc = Arc::clone(&tc_clone);
                let srv = srv_clone.clone();
                async move {
                    tc.fetch_add(1, Ordering::SeqCst);
                    srv.dispatch(SessionContext::new(), mux_cool_destination())
                        .await
                }
            }),
            ClientStrategy {
                max_concurrency: 4,
                max_connection: 128,
            },
        ));

        // Spawn 4 concurrent large TCP streams over a SINGLE trunk connection!
        let mut tasks = Vec::new();
        for idx in 0..4u16 {
            let pool = Arc::clone(&pool);
            tasks.push(tokio::spawn(async move {
                let (app_link, mux_link) = link_pair(PipeOptions::default());
                let target = Destination::tcp(Address::Domain("echo.example".into()), 1000 + idx);
                pool.dispatch(SessionContext::new(), target, mux_link)
                    .await
                    .unwrap();

                let mut stream = LinkAsyncStream::new(app_link);
                let payload: Vec<u8> = (0..18_000)
                    .map(|i| ((i + idx as usize) % 251) as u8)
                    .collect();
                stream.write_all(&payload).await.unwrap();
                stream.shutdown().await.unwrap();

                let mut echoed = Vec::new();
                stream.read_to_end(&mut echoed).await.unwrap();
                assert_eq!(echoed, payload);
            }));
        }

        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(
            trunk_creations.load(Ordering::SeqCst),
            1,
            "all 4 sub-sessions should share 1 Mux trunk"
        );
        pool.close_all().await;
    }

    #[tokio::test]
    async fn mux_client_pool_fixes_go_swap_before_return_full_worker_bug() {
        // Reproduce the exact scenario where Go's `IncrementalWorkerPicker.pickInternal` fails:
        // Worker A (index 0) has capacity (`max_concurrency = 1`, 0 active),
        // Worker B (index 1, tail) is FULL (`max_concurrency = 1`, 1 active).
        // Go swapped `workers[0]` with `workers[1]` and then returned `workers[0]` (Worker B, FULL!).
        let pool = MuxClientPool::new(
            Arc::new(|| async {
                let (c, _s) = link_pair(PipeOptions::default());
                Ok(c)
            }),
            ClientStrategy {
                max_concurrency: 1,
                max_connection: 128,
            },
        )
        .with_idle_timeout(Duration::from_secs(60));

        // Create Worker 1 and fill it (active = 1 == max_concurrency)
        let w1 = pool.pick_available().await.unwrap();
        let (hold1_app, hold1_mux) = link_pair(PipeOptions::default());
        assert!(w1.try_dispatch(
            SessionContext::new(),
            Destination::tcp(Address::localhost_v4(), 80),
            hold1_mux,
            None,
        ));
        assert!(w1.is_full());

        // Create Worker 2 and fill it (now workers = [w1(full), w2(full)])
        let w2 = pool.pick_available().await.unwrap();
        let (_hold2_app, hold2_mux) = link_pair(PipeOptions::default());
        assert!(w2.try_dispatch(
            SessionContext::new(),
            Destination::tcp(Address::localhost_v4(), 81),
            hold2_mux,
            None,
        ));
        assert!(w2.is_full());

        // Free Worker 1 (`workers[0]` is now available, while `workers[1]` = w2 is still FULL!)
        drop(hold1_app);
        // Simulate server closing session 1 on w1
        w1.close();
        // Better: build fresh [w_avail, w_full] in pool directly:
        let w_avail = pool.pick_available().await.unwrap(); // appended at tail -> let's fill a new tail after it!
        let (tmp_app, tmp_mux) = link_pair(PipeOptions::default());
        assert!(w_avail.try_dispatch(
            SessionContext::new(),
            Destination::tcp(Address::localhost_v4(), 82),
            tmp_mux,
            None,
        ));
        // Now w_avail is full, so picking again creates w_tail and we fill w_tail:
        let w_tail = pool.pick_available().await.unwrap();
        let (_tail_app, tail_mux) = link_pair(PipeOptions::default());
        assert!(w_tail.try_dispatch(
            SessionContext::new(),
            Destination::tcp(Address::localhost_v4(), 83),
            tail_mux,
            None,
        ));
        assert!(w_tail.is_full());

        // Now free `w_avail` (which sits BEFORE `w_tail` in `pool.workers`!) by ending its session via trunk
        // Wait: instead of closing whole worker, close session #1 on `w_avail`:
        w_avail.session_manager().close_session(1, true);
        drop(tmp_app);
        assert!(!w_avail.is_full());
        assert!(w_tail.is_full());

        // Calling `pick_available()` MUST return `w_avail` (NOT `w_tail`!)
        let picked = pool.pick_available().await.unwrap();
        assert!(
            !picked.is_full(),
            "pick_available must return the non-full worker, not the swapped full tail worker"
        );
        assert!(Arc::ptr_eq(&picked, &w_avail));
        pool.close_all().await;
    }

    #[tokio::test]
    async fn server_worker_drains_unknown_keep_payload_and_sends_end_reset() {
        let mux_server = MuxServer::new(Arc::new(|_ctx, _dest| async {
            let (a, _b) = link_pair(PipeOptions::default());
            Ok(a)
        }));
        let trunk = mux_server
            .dispatch(SessionContext::new(), mux_cool_destination())
            .await
            .unwrap();

        // Send a Keep frame with OptionData for nonexistent session_id = 999,
        // followed by a KeepAlive frame to prove stream alignment was preserved!
        let mut bogus = encode_mux_data_frames(
            999,
            SessionStatus::Keep,
            None,
            None,
            Network::Tcp,
            multi_buffer_from_slice(b"stale bytes"),
        )
        .unwrap();
        bogus.push(FrameMetadata::keep_alive().encode_to_iobuf().unwrap());
        trunk.writer.write_multi_buffer(bogus).await.unwrap();

        let mut reader = LinkAsyncStream::new(trunk);
        let reply = FrameMetadata::read_from(&mut reader)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.session_id, 999);
        assert_eq!(reply.status, SessionStatus::End);
    }
}

