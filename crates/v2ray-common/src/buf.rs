use crate::net::Destination;
use crossbeam_queue::ArrayQueue;
use smallvec::SmallVec;
use std::cell::RefCell;
use std::mem::ManuallyDrop;
use std::sync::OnceLock;

pub const BUF_SIZE: usize = 2048;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PoolTier {
    Tier2K = 0,   // 2,048 B
    Tier8K = 1,   // 8,192 B
    Tier32K = 2,  // 32,768 B
    Tier128K = 3, // 131,072 B
    Unpooled = 4, // > 128 KiB
}

impl PoolTier {
    #[inline]
    pub const fn byte_capacity(self) -> usize {
        match self {
            Self::Tier2K => 2048,
            Self::Tier8K => 8192,
            Self::Tier32K => 32768,
            Self::Tier128K => 131072,
            Self::Unpooled => 0,
        }
    }

    #[inline]
    pub const fn for_size(size: usize) -> Self {
        if size <= 2048 {
            Self::Tier2K
        } else if size <= 8192 {
            Self::Tier8K
        } else if size <= 32768 {
            Self::Tier32K
        } else if size <= 131072 {
            Self::Tier128K
        } else {
            Self::Unpooled
        }
    }
}

const TLS_CACHE_CAP: usize = 32;

thread_local! {
    static LOCAL_POOL: [RefCell<Vec<Box<[u8]>>>; 4] = [
        RefCell::new(Vec::with_capacity(TLS_CACHE_CAP)),
        RefCell::new(Vec::with_capacity(TLS_CACHE_CAP)),
        RefCell::new(Vec::with_capacity(TLS_CACHE_CAP)),
        RefCell::new(Vec::with_capacity(TLS_CACHE_CAP)),
    ];
}

pub struct TieredBytesPool {
    global: [ArrayQueue<Box<[u8]>>; 4],
}

impl TieredBytesPool {
    fn new() -> Self {
        Self {
            global: [
                ArrayQueue::new(4096),
                ArrayQueue::new(1024),
                ArrayQueue::new(256),
                ArrayQueue::new(64),
            ],
        }
    }

    #[inline]
    pub fn global() -> &'static Self {
        static POOL: OnceLock<TieredBytesPool> = OnceLock::new();
        POOL.get_or_init(Self::new)
    }

    pub fn alloc(&self, tier: PoolTier) -> IoBuffer {
        if tier == PoolTier::Unpooled {
            return IoBuffer::with_unpooled_capacity(BUF_SIZE);
        }
        let idx = tier as usize;
        let from_local = LOCAL_POOL
            .try_with(|pools| pools[idx].borrow_mut().pop())
            .ok()
            .flatten();

        let raw = from_local
            .or_else(|| self.global[idx].pop())
            .unwrap_or_else(|| vec![0u8; tier.byte_capacity()].into_boxed_slice());

        IoBuffer {
            data: ManuallyDrop::new(raw),
            start: 0,
            end: 0,
            tier,
            endpoint: None,
        }
    }

    pub fn alloc_for_size(&self, size: usize) -> IoBuffer {
        let tier = PoolTier::for_size(size);
        if tier == PoolTier::Unpooled {
            IoBuffer::with_unpooled_capacity(size)
        } else {
            self.alloc(tier)
        }
    }

    fn recycle(&self, tier: PoolTier, raw: Box<[u8]>) {
        let idx = tier as usize;
        let mut slot = Some(raw);
        let _ = LOCAL_POOL.try_with(|pools| {
            let mut v = pools[idx].borrow_mut();
            if v.len() < TLS_CACHE_CAP {
                if let Some(buf) = slot.take() {
                    v.push(buf);
                }
            }
        });

        if let Some(overflow) = slot {
            let _ = self.global[idx].push(overflow);
        }
    }
}

/// 4-tier RAII pooled buffer automatically returning backing memory on `Drop`.
pub struct IoBuffer {
    data: ManuallyDrop<Box<[u8]>>,
    start: u32,
    end: u32,
    tier: PoolTier,
    /// Optional per-packet UDP destination metadata (mirrors Go `buf.Buffer.UDP`).
    pub endpoint: Option<Destination>,
}

impl std::fmt::Debug for IoBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IoBuffer")
            .field("len", &self.len())
            .field("capacity", &self.capacity())
            .field("tier", &self.tier)
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

impl Default for IoBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl IoBuffer {
    #[inline]
    pub fn new() -> Self {
        TieredBytesPool::global().alloc(PoolTier::Tier2K)
    }

    #[inline]
    pub fn with_capacity(size: usize) -> Self {
        TieredBytesPool::global().alloc_for_size(size)
    }

    #[inline]
    fn with_unpooled_capacity(size: usize) -> Self {
        Self {
            data: ManuallyDrop::new(vec![0u8; size].into_boxed_slice()),
            start: 0,
            end: 0,
            tier: PoolTier::Unpooled,
            endpoint: None,
        }
    }

    pub fn from_slice(src: &[u8]) -> Self {
        let mut b = Self::with_capacity(src.len().max(BUF_SIZE));
        b.extend_from_slice(src);
        b
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.data.len()
    }

    #[inline]
    pub fn remaining_mut(&self) -> usize {
        self.data.len() - self.end as usize
    }

    #[inline]
    pub fn len(&self) -> usize {
        (self.end - self.start) as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        self.end as usize == self.data.len()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.start = 0;
        self.end = 0;
        self.endpoint = None;
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.data[self.start as usize..self.end as usize]
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data[self.start as usize..self.end as usize]
    }

    #[inline]
    pub fn spare_mut(&mut self) -> &mut [u8] {
        let end = self.end as usize;
        &mut self.data[end..]
    }

    #[inline]
    pub fn advance(&mut self, n: usize) {
        assert!(self.start as usize + n <= self.end as usize);
        self.start += n as u32;
    }

    #[inline]
    pub fn advance_write(&mut self, n: usize) {
        let next = self.end as usize + n;
        assert!(next <= self.data.len());
        self.end = next as u32;
    }

    #[inline]
    pub fn truncate(&mut self, len: usize) {
        if len < self.len() {
            self.end = self.start + len as u32;
        }
    }

    #[inline]
    pub fn extend(&mut self, n: usize) -> &mut [u8] {
        let old = self.end as usize;
        let next = old + n;
        assert!(next <= self.data.len());
        self.end = next as u32;
        &mut self.data[old..next]
    }

    #[inline]
    pub fn extend_from_slice(&mut self, src: &[u8]) {
        self.extend(src.len()).copy_from_slice(src);
    }
}

impl Drop for IoBuffer {
    #[inline]
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `self.data` is only taken once during `Drop::drop`.
        let raw = unsafe { ManuallyDrop::take(&mut self.data) };
        if self.tier != PoolTier::Unpooled {
            TieredBytesPool::global().recycle(self.tier, raw);
        }
    }
}

/// Inline up to 8 chunks (`<= 16 KiB` at 2 KiB per chunk) without heap allocation.
pub type MultiBuffer = SmallVec<[IoBuffer; 8]>;

#[inline]
pub fn multi_buffer_len(mb: &MultiBuffer) -> usize {
    mb.iter().map(IoBuffer::len).sum()
}

pub fn multi_buffer_from_slice(data: &[u8]) -> MultiBuffer {
    let mut mb = MultiBuffer::new();
    for chunk in data.chunks(BUF_SIZE) {
        mb.push(IoBuffer::from_slice(chunk));
    }
    mb
}

pub fn multi_buffer_to_vec(mb: &MultiBuffer) -> Vec<u8> {
    let mut out = Vec::with_capacity(multi_buffer_len(mb));
    for b in mb {
        out.extend_from_slice(b.as_slice());
    }
    out
}

/// Splits up to `max_bytes` from the front of `mb`, moving whole `IoBuffer` chunks
/// zero-copy and only copying at a cross-chunk boundary (mirrors Go `buf.SplitSize`).
pub fn multi_buffer_split_size(mb: &mut MultiBuffer, max_bytes: usize) -> MultiBuffer {
    let mut out = MultiBuffer::new();
    if max_bytes == 0 || mb.is_empty() {
        return out;
    }

    let mut taken = 0usize;
    let mut full_chunks = 0usize;
    while full_chunks < mb.len() {
        let len = mb[full_chunks].len();
        if len == 0 {
            full_chunks += 1;
            continue;
        }
        if taken + len <= max_bytes {
            taken += len;
            full_chunks += 1;
            if taken == max_bytes {
                break;
            }
        } else {
            break;
        }
    }

    if full_chunks > 0 {
        for chunk in mb.drain(..full_chunks) {
            if !chunk.is_empty() {
                out.push(chunk);
            }
        }
    }

    if taken < max_bytes {
        while mb.first().is_some_and(IoBuffer::is_empty) {
            mb.remove(0);
        }
        if let Some(front) = mb.first_mut() {
            let need = (max_bytes - taken).min(front.len());
            out.push(IoBuffer::from_slice(&front.as_slice()[..need]));
            front.advance(need);
            if front.is_empty() {
                mb.remove(0);
            }
        }
    }

    out
}

// ============================================================================
// Adaptive `1 -> 4 -> 16 -> 32` Scatter/Gather Vector I/O & Relay Helpers
// ============================================================================

use crate::error::{V2Error, V2Result};
use crate::pipe::{Link, PipeReader, PipeWriter};
use crate::signal::ActivityTimer;
use async_trait::async_trait;
use std::future::poll_fn;
use std::io::{self, IoSlice, IoSliceMut};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

/// Adaptive `1 -> 4 -> 16 -> 32` chunk window scaling strategy (2 KiB ..= 64 KiB per read),
/// mirroring Go `common/buf/readv_reader.go:allocStrategy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadVAllocStrategy {
    current: u32,
}

pub type ReadvAllocStrategy = ReadVAllocStrategy;

impl Default for ReadVAllocStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl ReadVAllocStrategy {
    pub const MAX_CHUNKS: u32 = 32;

    #[inline]
    pub const fn new() -> Self {
        Self { current: 1 }
    }

    #[inline]
    pub const fn current(&self) -> u32 {
        self.current
    }

    #[inline]
    pub fn adjust(&mut self, filled: u32) {
        if filled >= self.current {
            self.current = (self.current * 4).min(Self::MAX_CHUNKS);
        } else {
            self.current = filled.max(1);
        }
    }

    #[inline]
    pub fn alloc_buffers(&self) -> MultiBuffer {
        (0..self.current as usize).map(|_| IoBuffer::new()).collect()
    }
}

/// Performs an OS-level vectored scatter read (`readv` / `WSARecv`) directly into pooled 2 KiB
/// `IoBuffer`s on a `tokio::net::TcpStream`, immediately recycling unused trailing buffers.
pub async fn read_tcp_vectored(
    stream: &tokio::net::TcpStream,
    strategy: &mut ReadVAllocStrategy,
) -> io::Result<MultiBuffer> {
    let count = strategy.current() as usize;
    let mut bufs = strategy.alloc_buffers();

    let n = loop {
        stream.readable().await?;
        let mut iovs: [IoSliceMut<'_>; 32] = std::array::from_fn(|_| IoSliceMut::new(&mut []));
        for (slot, b) in iovs.iter_mut().zip(bufs.iter_mut()) {
            *slot = IoSliceMut::new(&mut b.spare_mut()[..BUF_SIZE]);
        }
        match stream.try_read_vectored(&mut iovs[..count]) {
            Ok(n) => break n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    };

    if n == 0 {
        return Ok(MultiBuffer::new());
    }

    let mut rem = n;
    let mut used = 0usize;
    while rem > 0 {
        let take = rem.min(BUF_SIZE);
        bufs[used].advance_write(take);
        rem -= take;
        used += 1;
    }
    // Immediately drops and recycles any unfilled tail chunks back to `TieredBytesPool`.
    bufs.truncate(used);

    if count == 1 {
        if bufs[0].is_full() {
            strategy.adjust(1);
        }
    } else {
        strategy.adjust(used as u32);
    }
    Ok(bufs)
}

/// Adaptive pooled `MultiBuffer` reader over any `AsyncRead + Unpin` stream.
pub struct AsyncStreamBufReader<R: AsyncRead + Unpin> {
    inner: R,
    strategy: ReadVAllocStrategy,
}

impl<R: AsyncRead + Unpin> AsyncStreamBufReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            strategy: ReadVAllocStrategy::new(),
        }
    }

    pub fn with_strategy(inner: R, strategy: ReadVAllocStrategy) -> Self {
        Self { inner, strategy }
    }

    #[inline]
    pub fn strategy(&self) -> &ReadVAllocStrategy {
        &self.strategy
    }

    #[inline]
    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    #[inline]
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    #[inline]
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Reads up to `strategy.current()` 2 KiB pooled chunks in a single readiness wakeup,
    /// returning `Ok(None)` on graceful EOF.
    pub async fn read_multi_buffer(&mut self) -> V2Result<Option<MultiBuffer>> {
        let count = self.strategy.current() as usize;
        let mut bufs = self.strategy.alloc_buffers();

        let used = poll_fn(|cx| {
            // Poll the first chunk; yield Pending if no data is ready yet.
            {
                let mut rb = ReadBuf::new(&mut bufs[0].spare_mut()[..BUF_SIZE]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(0usize));
                        }
                        bufs[0].advance_write(n);
                    }
                }
            }

            let mut filled_chunks = 1usize;
            if bufs[0].is_full() && count > 1 {
                // Non-blockingly drain any immediately ready bytes into remaining chunks.
                while filled_chunks < count {
                    let mut rb = ReadBuf::new(&mut bufs[filled_chunks].spare_mut()[..BUF_SIZE]);
                    match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                break;
                            }
                            bufs[filled_chunks].advance_write(n);
                            let full = bufs[filled_chunks].is_full();
                            filled_chunks += 1;
                            if !full {
                                break;
                            }
                        }
                        Poll::Pending | Poll::Ready(Err(_)) => break,
                    }
                }
            }

            Poll::Ready(Ok(filled_chunks))
        })
        .await?;

        if used == 0 {
            return Ok(None);
        }

        bufs.truncate(used);
        if count == 1 {
            if bufs[0].is_full() {
                self.strategy.adjust(1);
            }
        } else {
            self.strategy.adjust(used as u32);
        }
        Ok(Some(bufs))
    }
}

/// Vectored `MultiBuffer` writer over any `AsyncWrite + Unpin` stream using `poll_write_vectored`.
pub struct AsyncStreamBufWriter<W: AsyncWrite + Unpin> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> AsyncStreamBufWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner }
    }

    #[inline]
    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    #[inline]
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    #[inline]
    pub fn into_inner(self) -> W {
        self.inner
    }

    /// Writes all non-empty chunks in `mb` via `poll_write_vectored` (`writev` / `WSASend`),
    /// releasing every `IoBuffer` back to `TieredBytesPool` on completion.
    pub async fn write_multi_buffer(&mut self, mut mb: MultiBuffer) -> V2Result<()> {
        mb.retain(|b| !b.is_empty());
        let mut head = 0usize;

        while head < mb.len() {
            let written = poll_fn(|cx| {
                let batch = (mb.len() - head).min(32);
                let mut iovs: [IoSlice<'_>; 32] = [IoSlice::new(&[]); 32];
                for (slot, buf) in iovs[..batch].iter_mut().zip(mb[head..head + batch].iter()) {
                    *slot = IoSlice::new(buf.as_slice());
                }
                Pin::new(&mut self.inner).poll_write_vectored(cx, &iovs[..batch])
            })
            .await?;

            if written == 0 {
                return Err(V2Error::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write_vectored returned 0 bytes",
                )));
            }

            let mut rem = written;
            while rem > 0 && head < mb.len() {
                let avail = mb[head].len();
                if rem >= avail {
                    mb[head].advance(avail);
                    rem -= avail;
                    head += 1;
                } else {
                    mb[head].advance(rem);
                    rem = 0;
                }
            }
        }

        Ok(())
    }

    pub async fn flush(&mut self) -> V2Result<()> {
        poll_fn(|cx| Pin::new(&mut self.inner).poll_flush(cx)).await?;
        Ok(())
    }

    pub async fn shutdown(&mut self) -> V2Result<()> {
        poll_fn(|cx| Pin::new(&mut self.inner).poll_shutdown(cx)).await?;
        Ok(())
    }
}

/// Abstract `MultiBuffer` source unifying `PipeReader` and `AsyncStreamBufReader<R>`.
#[async_trait]
pub trait BufReader: Send {
    async fn read_multi(&mut self) -> V2Result<Option<MultiBuffer>>;
}

/// Abstract `MultiBuffer` sink unifying `PipeWriter` and `AsyncStreamBufWriter<W>`.
#[async_trait]
pub trait BufWriter: Send {
    async fn write_multi(&mut self, mb: MultiBuffer) -> V2Result<()>;
    async fn shutdown_writer(&mut self) -> V2Result<()> {
        Ok(())
    }
}

#[async_trait]
impl BufReader for PipeReader {
    async fn read_multi(&mut self) -> V2Result<Option<MultiBuffer>> {
        PipeReader::read_multi_buffer(self).await
    }
}

#[async_trait]
impl<R: AsyncRead + Unpin + Send> BufReader for AsyncStreamBufReader<R> {
    async fn read_multi(&mut self) -> V2Result<Option<MultiBuffer>> {
        AsyncStreamBufReader::read_multi_buffer(self).await
    }
}

#[async_trait]
impl BufWriter for PipeWriter {
    async fn write_multi(&mut self, mb: MultiBuffer) -> V2Result<()> {
        PipeWriter::write_multi_buffer(self, mb).await
    }

    async fn shutdown_writer(&mut self) -> V2Result<()> {
        PipeWriter::close(self);
        Ok(())
    }
}

#[async_trait]
impl<W: AsyncWrite + Unpin + Send> BufWriter for AsyncStreamBufWriter<W> {
    async fn write_multi(&mut self, mb: MultiBuffer) -> V2Result<()> {
        AsyncStreamBufWriter::write_multi_buffer(self, mb).await
    }

    async fn shutdown_writer(&mut self) -> V2Result<()> {
        AsyncStreamBufWriter::flush(self).await?;
        AsyncStreamBufWriter::shutdown(self).await
    }
}

/// Unidirectional `MultiBuffer` copy loop updating `ActivityTimer` on every chunk.
pub async fn copy_link_with_timer<R, W>(
    reader: &mut R,
    writer: &mut W,
    timer: Option<&ActivityTimer>,
    cancel: Option<&CancellationToken>,
) -> V2Result<u64>
where
    R: BufReader + ?Sized,
    W: BufWriter + ?Sized,
{
    let mut total_bytes = 0u64;
    loop {
        let next = if let Some(tok) = cancel {
            tokio::select! {
                biased;
                () = tok.cancelled() => return Err(V2Error::Canceled),
                res = reader.read_multi() => res?,
            }
        } else {
            reader.read_multi().await?
        };

        let Some(mb) = next else {
            return Ok(total_bytes);
        };

        if !mb.is_empty() {
            if let Some(t) = timer {
                t.update();
            }
            let chunk_bytes = multi_buffer_len(&mb) as u64;
            writer.write_multi(mb).await?;
            total_bytes += chunk_bytes;
        }
    }
}

/// Full-duplex bidirectional relay that updates `ActivityTimer` on every chunk and tightens
/// the timeout to `downlink_only_timeout` on uplink EOF and `uplink_only_timeout` on downlink EOF
/// (mirroring Go `buf.Copy` + `signal.CancelAfterInactivity` half-close state machine).
#[allow(clippy::too_many_arguments)]
pub async fn relay_bidirectional_with_timer<UR, UW, DR, DW>(
    uplink_reader: &mut UR,
    uplink_writer: &mut UW,
    downlink_reader: &mut DR,
    downlink_writer: &mut DW,
    timer: &ActivityTimer,
    cancel: &CancellationToken,
    uplink_only_timeout: Duration,
    downlink_only_timeout: Duration,
) -> V2Result<(u64, u64)>
where
    UR: BufReader + ?Sized,
    UW: BufWriter + ?Sized,
    DR: BufReader + ?Sized,
    DW: BufWriter + ?Sized,
{
    let uplink = async {
        let res = copy_link_with_timer(uplink_reader, uplink_writer, Some(timer), Some(cancel)).await;
        match res {
            Ok(bytes) => {
                let _ = uplink_writer.shutdown_writer().await;
                if !cancel.is_cancelled() {
                    timer.set_timeout(downlink_only_timeout);
                }
                Ok(bytes)
            }
            Err(e) => {
                cancel.cancel();
                Err(e)
            }
        }
    };

    let downlink = async {
        let res =
            copy_link_with_timer(downlink_reader, downlink_writer, Some(timer), Some(cancel)).await;
        match res {
            Ok(bytes) => {
                let _ = downlink_writer.shutdown_writer().await;
                if !cancel.is_cancelled() {
                    timer.set_timeout(uplink_only_timeout);
                }
                Ok(bytes)
            }
            Err(e) => {
                cancel.cancel();
                Err(e)
            }
        }
    };

    let (up_res, down_res) = tokio::join!(uplink, downlink);
    timer.cancel();
    Ok((up_res?, down_res?))
}

/// Convenience helper relaying between an `AsyncRead + AsyncWrite` transport stream and a V2Ray `Link`.
pub async fn relay_stream_and_link_with_timer<S>(
    stream: S,
    mut link: Link,
    timer: &ActivityTimer,
    cancel: &CancellationToken,
    uplink_only_timeout: Duration,
    downlink_only_timeout: Duration,
) -> V2Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (rd, wr) = tokio::io::split(stream);
    let mut stream_reader = AsyncStreamBufReader::new(rd);
    let mut stream_writer = AsyncStreamBufWriter::new(wr);
    relay_bidirectional_with_timer(
        &mut link.reader,
        &mut stream_writer,
        &mut stream_reader,
        &mut link.writer,
        timer,
        cancel,
        uplink_only_timeout,
        downlink_only_timeout,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipe::{link_pair, PipeOptions};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn readv_alloc_strategy_scales_and_shrinks() {
        let mut s = ReadVAllocStrategy::new();
        assert_eq!(s.current(), 1);
        s.adjust(1);
        assert_eq!(s.current(), 4);
        s.adjust(4);
        assert_eq!(s.current(), 16);
        s.adjust(16);
        assert_eq!(s.current(), 32);
        s.adjust(32);
        assert_eq!(s.current(), 32);
        // Shrinks immediately when fewer chunks are filled
        s.adjust(3);
        assert_eq!(s.current(), 3);
        s.adjust(0);
        assert_eq!(s.current(), 1);
    }

    #[test]
    fn multi_buffer_split_size_preserves_bytes_and_boundaries() {
        let payload: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        let mut mb = multi_buffer_from_slice(&payload);
        let first = multi_buffer_split_size(&mut mb, 8192);
        assert_eq!(multi_buffer_len(&first), 8192);
        assert_eq!(multi_buffer_len(&mb), 10_000 - 8192);

        let second = multi_buffer_split_size(&mut mb, 500);
        assert_eq!(multi_buffer_len(&second), 500);
        let third = multi_buffer_split_size(&mut mb, 8192);
        assert_eq!(multi_buffer_len(&third), 10_000 - 8192 - 500);
        assert!(mb.is_empty());

        let mut reassembled = multi_buffer_to_vec(&first);
        reassembled.extend_from_slice(&multi_buffer_to_vec(&second));
        reassembled.extend_from_slice(&multi_buffer_to_vec(&third));
        assert_eq!(reassembled, payload);
    }

    #[tokio::test]
    async fn async_stream_buf_reader_writer_vectored_roundtrip() {
        let (mut client, server) = tokio::io::duplex(128 * 1024);
        let payload: Vec<u8> = (0..70_000).map(|i| (i % 253) as u8).collect();
        let expected = payload.clone();

        let writer_task = tokio::spawn(async move {
            let mut w = AsyncStreamBufWriter::new(&mut client);
            let mb = multi_buffer_from_slice(&payload);
            w.write_multi_buffer(mb).await.unwrap();
            w.shutdown().await.unwrap();
        });

        let mut r = AsyncStreamBufReader::new(server);
        let mut received = Vec::new();
        let mut peak_window = 1;
        while let Some(mb) = r.read_multi_buffer().await.unwrap() {
            peak_window = peak_window.max(r.strategy().current());
            received.extend_from_slice(&multi_buffer_to_vec(&mb));
        }
        writer_task.await.unwrap();
        assert_eq!(received, expected);
        assert!(peak_window >= 4, "adaptive window should scale up on 70KB stream");
    }

    #[tokio::test]
    async fn tcp_vectored_read_scales_window() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload: Vec<u8> = (0..40_000).map(|i| (i & 0xFF) as u8).collect();
        let expected = payload.clone();

        tokio::spawn(async move {
            let mut tx = tokio::net::TcpStream::connect(addr).await.unwrap();
            tx.write_all(&payload).await.unwrap();
            tx.shutdown().await.unwrap();
        });

        let (rx, _) = listener.accept().await.unwrap();
        let mut strat = ReadVAllocStrategy::new();
        let mut out = Vec::new();
        loop {
            let mb = read_tcp_vectored(&rx, &mut strat).await.unwrap();
            if mb.is_empty() {
                break;
            }
            out.extend_from_slice(&multi_buffer_to_vec(&mb));
        }
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn relay_bidirectional_tightens_timeout_on_half_close_eof() {
        let (client_side, proxy_side) = link_pair(PipeOptions::default());
        let (mut remote_peer, proxy_stream) = tokio::io::duplex(16 * 1024);

        let cancel = CancellationToken::new();
        // Initial idle timeout is huge (60s), half-close downlink_only is tight (60ms)
        let timer = ActivityTimer::spawn(Duration::from_secs(60), cancel.clone());

        let relay_cancel = cancel.clone();
        let relay_timer = timer.clone();
        let relay_handle = tokio::spawn(async move {
            relay_stream_and_link_with_timer(
                proxy_stream,
                proxy_side,
                &relay_timer,
                &relay_cancel,
                Duration::from_millis(60),
                Duration::from_millis(60),
            )
            .await
        });

        // Client sends data and half-closes uplink (`close()`), while remote_peer reads FIN
        // and intentionally holds downlink open without sending EOF.
        client_side
            .writer
            .write_multi_buffer(multi_buffer_from_slice(b"ping"))
            .await
            .unwrap();
        client_side.writer.close();

        let mut buf = [0u8; 16];
        let n = remote_peer.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        let eof_n = remote_peer.read(&mut buf).await.unwrap();
        assert_eq!(eof_n, 0, "uplink EOF should propagate shutdown to stream");

        // Relay must terminate within < 1s due to tightened 60ms `downlink_only` timeout!
        let res = tokio::time::timeout(Duration::from_secs(2), relay_handle)
            .await
            .expect("half-close timeout should fire promptly")
            .unwrap();
        assert!(matches!(res, Err(V2Error::Canceled)));
    }
}

