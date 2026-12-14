use crate::buf::{multi_buffer_from_slice, multi_buffer_len, IoBuffer, MultiBuffer};
use crate::error::{V2Error, V2Result};
use parking_lot::Mutex;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug, Clone, Copy, Default)]
pub struct PipeOptions {
    pub size_limit: Option<usize>,
    pub discard_overflow: bool,
}

impl PipeOptions {
    #[inline]
    pub const fn with_size_limit(limit: usize) -> Self {
        Self {
            size_limit: Some(limit),
            discard_overflow: false,
        }
    }

    #[inline]
    pub const fn udp_discarding(limit: usize) -> Self {
        Self {
            size_limit: Some(limit),
            discard_overflow: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PipeState {
    Open,
    Closed,
    Errored,
}

struct PipeInner {
    buf: MultiBuffer,
    byte_len: usize,
    state: PipeState,
    limit: Option<usize>,
    discard_overflow: bool,
    reader_waker: Option<Waker>,
    writer_waker: Option<Waker>,
}

#[derive(Clone)]
pub struct PipeReader(Arc<Mutex<PipeInner>>);

#[derive(Clone)]
pub struct PipeWriter(Arc<Mutex<PipeInner>>);

#[derive(Clone)]
pub struct Link {
    pub reader: PipeReader,
    pub writer: PipeWriter,
}

pub fn pipe(opts: PipeOptions) -> (PipeReader, PipeWriter) {
    let inner = Arc::new(Mutex::new(PipeInner {
        buf: MultiBuffer::new(),
        byte_len: 0,
        state: PipeState::Open,
        limit: opts.size_limit,
        discard_overflow: opts.discard_overflow,
        reader_waker: None,
        writer_waker: None,
    }));
    (PipeReader(Arc::clone(&inner)), PipeWriter(inner))
}

/// Create a bidirectional pair of `Link`s (`(inbound_side, outbound_side)`).
pub fn link_pair(opts: PipeOptions) -> (Link, Link) {
    let (up_r, up_w) = pipe(opts);
    let (down_r, down_w) = pipe(opts);
    (
        Link {
            reader: down_r,
            writer: up_w,
        },
        Link {
            reader: up_r,
            writer: down_w,
        },
    )
}

impl PipeReader {
    /// Returns `Ok(Some(mb))` on data, `Ok(None)` on graceful EOF (`Closed`), and `Err(PipeClosed)` on `interrupt()`.
    pub async fn read_multi_buffer(&self) -> V2Result<Option<MultiBuffer>> {
        poll_fn(|cx| self.poll_read_multi_buffer(cx)).await
    }

    pub fn poll_read_multi_buffer(&self, cx: &mut Context<'_>) -> Poll<V2Result<Option<MultiBuffer>>> {
        let mut g = self.0.lock();
        if g.state == PipeState::Errored {
            return Poll::Ready(Err(V2Error::PipeClosed));
        }
        if !g.buf.is_empty() {
            let out = std::mem::take(&mut g.buf);
            g.byte_len = 0;
            if let Some(w) = g.writer_waker.take() {
                w.wake();
            }
            return Poll::Ready(Ok(Some(out)));
        }
        if g.state == PipeState::Closed {
            return Poll::Ready(Ok(None));
        }
        g.reader_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    pub fn interrupt(&self) {
        let mut g = self.0.lock();
        if g.state != PipeState::Errored {
            g.state = PipeState::Errored;
            g.buf.clear();
            g.byte_len = 0;
            if let Some(w) = g.reader_waker.take() {
                w.wake();
            }
            if let Some(w) = g.writer_waker.take() {
                w.wake();
            }
        }
    }
}

impl PipeWriter {
    pub async fn write_multi_buffer(&self, mut mb: MultiBuffer) -> V2Result<()> {
        mb.retain(|b| !b.is_empty());
        let incoming_bytes = multi_buffer_len(&mb);
        if incoming_bytes == 0 && mb.is_empty() {
            return Ok(());
        }
        let mut slot = Some(mb);
        let should_yield = poll_fn(|cx| {
            let mut g = self.0.lock();
            if g.state != PipeState::Open {
                slot.take();
                if let Some(w) = g.reader_waker.take() {
                    w.wake();
                }
                return Poll::Ready(Err(V2Error::PipeClosed));
            }
            // Anti-deadlock rule from Go `transport/pipe/impl.go`:
            // an empty pipe (`byte_len == 0`) always accepts a single oversized write.
            if g.limit.is_some_and(|lim| g.byte_len > lim) {
                if g.discard_overflow {
                    slot.take();
                    return Poll::Ready(Ok(false));
                }
                g.writer_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let was_non_empty = g.byte_len > 0;
            g.buf.extend(slot.take().unwrap());
            g.byte_len += incoming_bytes;
            if let Some(w) = g.reader_waker.take() {
                w.wake();
            }
            Poll::Ready(Ok(was_non_empty))
        })
        .await?;

        if should_yield {
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    pub fn close(&self) {
        let mut g = self.0.lock();
        if g.state == PipeState::Open {
            g.state = PipeState::Closed;
            if let Some(w) = g.reader_waker.take() {
                w.wake();
            }
            if let Some(w) = g.writer_waker.take() {
                w.wake();
            }
        }
    }

    pub fn interrupt(&self) {
        let mut g = self.0.lock();
        if g.state != PipeState::Errored {
            g.state = PipeState::Errored;
            g.buf.clear();
            g.byte_len = 0;
            if let Some(w) = g.reader_waker.take() {
                w.wake();
            }
            if let Some(w) = g.writer_waker.take() {
                w.wake();
            }
        }
    }
}

/// Adapts a V2Ray `Link` into a standard `tokio::io::AsyncRead + AsyncWrite` byte stream.
pub struct LinkAsyncStream {
    link: Link,
    pending_read: MultiBuffer,
    chunk_idx: usize,
}

impl LinkAsyncStream {
    pub fn new(link: Link) -> Self {
        Self {
            link,
            pending_read: MultiBuffer::new(),
            chunk_idx: 0,
        }
    }

    pub fn into_inner(self) -> Link {
        self.link
    }
}

impl AsyncRead for LinkAsyncStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.chunk_idx >= self.pending_read.len() {
            self.pending_read.clear();
            self.chunk_idx = 0;
            match self.link.reader.poll_read_multi_buffer(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(Some(mb))) => {
                    self.pending_read = mb;
                }
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())));
                }
            }
        }

        let idx = self.chunk_idx;
        let chunk: &mut IoBuffer = &mut self.pending_read[idx];
        let take = buf.remaining().min(chunk.len());
        buf.put_slice(&chunk.as_slice()[..take]);
        chunk.advance(take);
        if chunk.is_empty() {
            self.chunk_idx += 1;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for LinkAsyncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut g = self.link.writer.0.lock();
        if g.state != PipeState::Open {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed")));
        }
        if g.limit.is_some_and(|lim| g.byte_len > lim) {
            if g.discard_overflow {
                return Poll::Ready(Ok(buf.len()));
            }
            g.writer_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let mb = multi_buffer_from_slice(buf);
        g.buf.extend(mb);
        g.byte_len += buf.len();
        if let Some(w) = g.reader_waker.take() {
            w.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.link.writer.close();
        Poll::Ready(Ok(()))
    }
}
