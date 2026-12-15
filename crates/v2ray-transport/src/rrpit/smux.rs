use bytes::BytesMut;
use parking_lot::Mutex;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

/// Exact `xtaci/smux` 8-byte little-endian frame header:
/// `[ver: u8 (1 or 2) | cmd: u8 (SYN=0, FIN=1, PSH=2, NOP=3, UPD=4) | len: u16 LE | sid: u32 LE | payload]`
pub const SMUX_HEADER_LEN: usize = 8;
pub const SMUX_UPD_PAYLOAD_LEN: usize = 8;
pub const SMUX_DEFAULT_VERSION: u8 = 1;
pub const SMUX_DEFAULT_MAX_STREAM_BUFFER: u32 = 65_536;
pub const SMUX_INITIAL_PEER_WINDOW: u32 = 262_144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SmuxCmd {
    Syn = 0,
    Fin = 1,
    Psh = 2,
    Nop = 3,
    Upd = 4,
}

impl SmuxCmd {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Syn),
            1 => Some(Self::Fin),
            2 => Some(Self::Psh),
            3 => Some(Self::Nop),
            4 => Some(Self::Upd),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmuxFrame {
    pub version: u8,
    pub cmd: SmuxCmd,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

impl SmuxFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SMUX_HEADER_LEN + self.payload.len());
        out.push(self.version);
        out.push(self.cmd as u8);
        out.extend_from_slice(&(self.payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.stream_id.to_le_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn upd(stream_id: u32, consumed: u32, window: u32) -> Self {
        let mut payload = Vec::with_capacity(SMUX_UPD_PAYLOAD_LEN);
        payload.extend_from_slice(&consumed.to_le_bytes());
        payload.extend_from_slice(&window.to_le_bytes());
        Self {
            version: 2,
            cmd: SmuxCmd::Upd,
            stream_id,
            payload,
        }
    }

    pub fn nop(version: u8) -> Self {
        Self {
            version,
            cmd: SmuxCmd::Nop,
            stream_id: 0,
            payload: Vec::new(),
        }
    }

    pub fn parse_upd_payload(&self) -> Option<(u32, u32)> {
        if self.cmd != SmuxCmd::Upd || self.payload.len() != SMUX_UPD_PAYLOAD_LEN {
            return None;
        }
        let consumed = u32::from_le_bytes(self.payload[0..4].try_into().ok()?);
        let window = u32::from_le_bytes(self.payload[4..8].try_into().ok()?);
        Some((consumed, window))
    }

    pub fn try_decode(src: &mut BytesMut) -> io::Result<Option<Self>> {
        if src.len() < SMUX_HEADER_LEN {
            return Ok(None);
        }
        let version = src[0];
        if version != 1 && version != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported smux version {version}"),
            ));
        }
        let cmd = SmuxCmd::from_byte(src[1]).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown smux command {}", src[1]),
            )
        })?;
        let len = u16::from_le_bytes([src[2], src[3]]) as usize;
        let stream_id = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
        if src.len() < SMUX_HEADER_LEN + len {
            return Ok(None);
        }
        let _ = src.split_to(SMUX_HEADER_LEN);
        let payload = src.split_to(len).to_vec();
        Ok(Some(Self {
            version,
            cmd,
            stream_id,
            payload,
        }))
    }
}

/// Per-stream v2 TX flow-control state updated by peer `UPD` frames (`xtaci/smux/stream.go`).
pub struct SmuxPeerWindow {
    inner: Mutex<PeerWindowInner>,
}

struct PeerWindowInner {
    peer_consumed: u32,
    peer_window: u32,
    closed: bool,
    waker: Option<Waker>,
}

impl SmuxPeerWindow {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(PeerWindowInner {
                peer_consumed: 0,
                peer_window: SMUX_INITIAL_PEER_WINDOW,
                closed: false,
                waker: None,
            }),
        })
    }

    pub fn update(&self, consumed: u32, window: u32) {
        let mut g = self.inner.lock();
        g.peer_consumed = consumed;
        g.peer_window = window;
        if let Some(w) = g.waker.take() {
            w.wake();
        }
    }

    pub fn mark_closed(&self) {
        let mut g = self.inner.lock();
        g.closed = true;
        if let Some(w) = g.waker.take() {
            w.wake();
        }
    }

    fn available_or_register(&self, num_written: u32, waker: &Waker) -> Result<usize, ()> {
        let mut g = self.inner.lock();
        if g.closed {
            return Err(());
        }
        let in_flight = num_written.wrapping_sub(g.peer_consumed);
        let avail = g.peer_window.saturating_sub(in_flight) as usize;
        if avail == 0 {
            g.waker = Some(waker.clone());
        }
        Ok(avail)
    }
}

/// Multiplexed `AsyncRead + AsyncWrite` stream inside an `rrpit` Smux v1/v2 session.
pub struct SmuxStream {
    pub version: u8,
    pub stream_id: u32,
    pub frame_tx: mpsc::Sender<SmuxFrame>,
    pub data_rx: mpsc::Receiver<Vec<u8>>,
    pub rx_buf: BytesMut,
    pub max_frame_size: usize,
    pub max_stream_buffer: u32,
    pub num_read: u32,
    pub read_incr: u32,
    pub num_written: u32,
    pub peer_window: Arc<SmuxPeerWindow>,
    pub eof: bool,
    pub sent_fin: bool,
}

impl SmuxStream {
    pub fn new(
        version: u8,
        stream_id: u32,
        frame_tx: mpsc::Sender<SmuxFrame>,
        data_rx: mpsc::Receiver<Vec<u8>>,
        max_frame_size: usize,
        max_stream_buffer: u32,
        peer_window: Arc<SmuxPeerWindow>,
    ) -> Self {
        Self {
            version,
            stream_id,
            frame_tx,
            data_rx,
            rx_buf: BytesMut::new(),
            max_frame_size: max_frame_size.max(1),
            max_stream_buffer: max_stream_buffer.max(1024),
            num_read: 0,
            read_incr: 0,
            num_written: 0,
            peer_window,
            eof: false,
            sent_fin: false,
        }
    }

    fn maybe_send_v2_window_update(&mut self, consumed_now: usize) {
        if self.version != 2 || consumed_now == 0 {
            return;
        }
        let delta = consumed_now as u32;
        self.num_read = self.num_read.wrapping_add(delta);
        self.read_incr = self.read_incr.saturating_add(delta);
        let threshold = (self.max_stream_buffer / 2).max(1);
        // Match Go `xtaci/smux/stream.go:345`: send UPD on first read or whenever half window read.
        if self.read_incr >= threshold || self.num_read == delta {
            self.read_incr = 0;
            let _ = self.frame_tx.try_send(SmuxFrame::upd(
                self.stream_id,
                self.num_read,
                self.max_stream_buffer,
            ));
        }
    }
}

impl Drop for SmuxStream {
    fn drop(&mut self) {
        if !self.sent_fin {
            let _ = self.frame_tx.try_send(SmuxFrame {
                version: self.version,
                cmd: SmuxCmd::Fin,
                stream_id: self.stream_id,
                payload: Vec::new(),
            });
        }
    }
}

impl AsyncRead for SmuxStream {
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
                this.maybe_send_v2_window_update(take);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.data_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(chunk)) => {
                    if chunk.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_buf.extend_from_slice(&chunk);
                }
            }
        }
    }
}

impl AsyncWrite for SmuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.sent_fin {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux stream already closed",
            )));
        }

        let mut take = buf.len().min(self.max_frame_size);
        if self.version == 2 {
            match self
                .peer_window
                .available_or_register(self.num_written, cx.waker())
            {
                Err(()) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "smux stream closed",
                    )));
                }
                Ok(0) => return Poll::Pending,
                Ok(avail) => {
                    take = take.min(avail);
                }
            }
        }

        let frame = SmuxFrame {
            version: self.version,
            cmd: SmuxCmd::Psh,
            stream_id: self.stream_id,
            payload: buf[..take].to_vec(),
        };
        match self.frame_tx.try_send(frame) {
            Ok(()) => {
                self.num_written = self.num_written.wrapping_add(take as u32);
                Poll::Ready(Ok(take))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux multiplexer closed",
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
        if !self.sent_fin {
            self.sent_fin = true;
            let _ = self.frame_tx.try_send(SmuxFrame {
                version: self.version,
                cmd: SmuxCmd::Fin,
                stream_id: self.stream_id,
                payload: Vec::new(),
            });
        }
        Poll::Ready(Ok(()))
    }
}
