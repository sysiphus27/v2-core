use crate::buf::{multi_buffer_from_slice, multi_buffer_len, IoBuffer, MultiBuffer};
use crate::error::{V2Error, V2Result};
use parking_lot::Mutex;
use smallvec::SmallVec;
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
    writer_wakers: SmallVec<[Waker; 4]>,
    close_wakers: SmallVec<[Waker; 2]>,
}

impl PipeInner {
    #[inline]
    fn register_writer_waker(&mut self, waker: &Waker) {
        if !self.writer_wakers.iter().any(|w| w.will_wake(waker)) {
            self.writer_wakers.push(waker.clone());
        }
    }

    #[inline]
    fn register_close_waker(&mut self, waker: &Waker) {
        if !self.close_wakers.iter().any(|w| w.will_wake(waker)) {
            self.close_wakers.push(waker.clone());
        }
    }

    #[inline]
    fn wake_all_writers(&mut self) {
        for w in self.writer_wakers.drain(..) {
            w.wake();
        }
    }

    #[inline]
    fn wake_all_closed(&mut self) {
        for w in self.close_wakers.drain(..) {
            w.wake();
        }
    }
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
        writer_wakers: SmallVec::new(),
        close_wakers: SmallVec::new(),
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
            g.wake_all_writers();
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
            g.wake_all_writers();
            g.wake_all_closed();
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
                g.register_writer_waker(cx.waker());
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

    #[inline]
    pub fn is_closed_or_errored(&self) -> bool {
        self.0.lock().state != PipeState::Open
    }

    /// Resolves as soon as this pipe is closed or interrupted (enables immediate backward
    /// cancellation in relay tasks such as `CachedReader` and `metered_pipe`).
    pub async fn closed_or_errored(&self) {
        poll_fn(|cx| {
            let mut g = self.0.lock();
            if g.state != PipeState::Open {
                Poll::Ready(())
            } else {
                g.register_close_waker(cx.waker());
                Poll::Pending
            }
        })
        .await;
    }

    pub fn close(&self) {
        let mut g = self.0.lock();
        if g.state == PipeState::Open {
            g.state = PipeState::Closed;
            if let Some(w) = g.reader_waker.take() {
                w.wake();
            }
            g.wake_all_writers();
            g.wake_all_closed();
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
            g.wake_all_writers();
            g.wake_all_closed();
        }
    }
}

/// Adapts a V2Ray `Link` into a standard `tokio::io::AsyncRead + AsyncWrite` byte stream.
/// Closes writer and interrupts reader on `Drop` so dropped streams never leave peers hanging.
pub struct LinkAsyncStream {
    link: Option<Link>,
    pending_read: MultiBuffer,
    chunk_idx: usize,
}

impl LinkAsyncStream {
    pub fn new(link: Link) -> Self {
        Self {
            link: Some(link),
            pending_read: MultiBuffer::new(),
            chunk_idx: 0,
        }
    }

    pub fn into_inner(mut self) -> Link {
        self.link
            .take()
            .expect("LinkAsyncStream::into_inner called on valid stream")
    }
}

impl Drop for LinkAsyncStream {
    fn drop(&mut self) {
        if let Some(link) = self.link.take() {
            link.writer.close();
            link.reader.interrupt();
        }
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
            let Some(link) = self.link.as_ref() else {
                return Poll::Ready(Ok(()));
            };
            match link.reader.poll_read_multi_buffer(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(None)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(Some(mb))) => {
                    self.pending_read = mb;
                }
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )));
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
        let Some(link) = self.link.as_ref() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "pipe closed",
            )));
        };
        let mut g = link.writer.0.lock();
        if g.state != PipeState::Open {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "pipe closed",
            )));
        }
        if g.limit.is_some_and(|lim| g.byte_len > lim) {
            if g.discard_overflow {
                return Poll::Ready(Ok(buf.len()));
            }
            g.register_writer_waker(cx.waker());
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
        if let Some(link) = self.link.as_ref() {
            link.writer.close();
        }
        Poll::Ready(Ok(()))
    }
}
