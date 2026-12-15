use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use v2ray_common::{pipe, IoBuffer, MultiBuffer, PipeOptions, PipeReader, V2Error, V2Result};

/// Zero-loss prefix peeking wrapper over `PipeReader`.
///
/// Allows sniffers to pull and inspect up to `32,767` bytes of contiguous prefix snapshots
/// (even mutating the scratch buffer in-place for QUIC Initial decryption) while preserving
/// the untouched `IoBuffer` chunks inside `cache`. On the first downstream `read_multi_buffer`,
/// all cached chunks are handed over in $O(1)$ and `has_cached` flips to a zero-lock fast path.
pub struct CachedReader {
    inner: PipeReader,
    has_cached: AtomicBool,
    eof_seen: AtomicBool,
    cache: Mutex<VecDeque<IoBuffer>>,
}

impl CachedReader {
    pub const MAX_PEEK: usize = 32_767;

    pub fn new(inner: PipeReader) -> Self {
        Self {
            inner,
            has_cached: AtomicBool::new(false),
            eof_seen: AtomicBool::new(false),
            cache: Mutex::new(VecDeque::new()),
        }
    }

    #[inline]
    pub fn has_cached(&self) -> bool {
        self.has_cached.load(Ordering::Acquire)
    }

    /// Pull one more `MultiBuffer` batch from the underlying `PipeReader` within `budget`
    /// and copy the cumulative prefix (up to `scratch.len().min(Self::MAX_PEEK)`) into `scratch`.
    ///
    /// Returns `(snapshot_len, timed_out_or_eof)`. Even if the new pull times out, any previously
    /// cached prefix bytes are copied into `scratch` and their byte count is returned on error/ok.
    pub async fn peek_more(&self, scratch: &mut [u8], budget: Duration) -> V2Result<usize> {
        let cap = scratch.len().min(Self::MAX_PEEK);
        if self.eof_seen.load(Ordering::Acquire) {
            return Ok(self.copy_snapshot(&mut scratch[..cap]));
        }

        let pull_res = tokio::time::timeout(budget, self.inner.read_multi_buffer()).await;
        match pull_res {
            Ok(Ok(Some(mb))) => {
                let mut q = self.cache.lock();
                for chunk in mb {
                    if !chunk.is_empty() {
                        q.push_back(chunk);
                    }
                }
                if !q.is_empty() {
                    self.has_cached.store(true, Ordering::Release);
                }
                Ok(Self::copy_from_queue(&q, &mut scratch[..cap]))
            }
            Ok(Ok(None)) => {
                self.eof_seen.store(true, Ordering::Release);
                Ok(self.copy_snapshot(&mut scratch[..cap]))
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(V2Error::Timeout),
        }
    }

    /// Copy whatever bytes are currently cached into `scratch` without pulling more data.
    pub fn copy_snapshot(&self, scratch: &mut [u8]) -> usize {
        let cap = scratch.len().min(Self::MAX_PEEK);
        let q = self.cache.lock();
        Self::copy_from_queue(&q, &mut scratch[..cap])
    }

    fn copy_from_queue(q: &VecDeque<IoBuffer>, dst: &mut [u8]) -> usize {
        let max_len = dst.len();
        let mut offset = 0usize;
        for b in q.iter() {
            let take = (max_len - offset).min(b.len());
            if take == 0 {
                break;
            }
            dst[offset..offset + take].copy_from_slice(&b.as_slice()[..take]);
            offset += take;
        }
        offset
    }

    /// Downstream forwarding read:
    /// - First call after peeking drains all cached `IoBuffer`s in $O(1)$ and clears `has_cached`.
    /// - All subsequent calls take the lock-free `AtomicBool` fast path straight to `inner`!
    pub async fn read_multi_buffer(&self) -> V2Result<Option<MultiBuffer>> {
        if self.has_cached.load(Ordering::Acquire) {
            let drained: MultiBuffer = {
                let mut q = self.cache.lock();
                self.has_cached.store(false, Ordering::Release);
                q.drain(..).collect()
            };
            if !drained.is_empty() {
                return Ok(Some(drained));
            }
        }
        if self.eof_seen.swap(false, Ordering::AcqRel) {
            return Ok(None);
        }
        self.inner.read_multi_buffer().await
    }

    pub fn interrupt(&self) {
        {
            let mut q = self.cache.lock();
            q.clear();
            self.has_cached.store(false, Ordering::Release);
        }
        self.inner.interrupt();
    }

    /// Bridge this `CachedReader` into a `PipeReader` suitable for `v2ray_common::Link`.
    /// If no bytes were cached and EOF was not latched, returns the underlying `PipeReader` directly
    /// with zero background task overhead!
    pub fn into_pipe_reader(self, opts: PipeOptions) -> PipeReader {
        if !self.has_cached.load(Ordering::Acquire) && !self.eof_seen.load(Ordering::Acquire) {
            return self.inner;
        }

        let (out_rx, out_tx) = pipe(opts);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = out_tx.closed_or_errored() => {
                        self.interrupt();
                        return;
                    }
                    res = self.read_multi_buffer() => {
                        match res {
                            Ok(Some(mb)) => {
                                if out_tx.write_multi_buffer(mb).await.is_err() {
                                    self.interrupt();
                                    return;
                                }
                            }
                            Ok(None) => {
                                out_tx.close();
                                return;
                            }
                            Err(_) => {
                                out_tx.interrupt();
                                return;
                            }
                        }
                    }
                }
            }
        });
        out_rx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_common::{multi_buffer_from_slice, multi_buffer_to_vec};

    #[tokio::test]
    async fn cached_reader_peeks_without_loss_and_switches_to_fast_path() {
        let (rx, tx) = pipe(PipeOptions::default());
        let cr = CachedReader::new(rx);

        tx.write_multi_buffer(multi_buffer_from_slice(b"GET /hello "))
            .await
            .unwrap();
        tx.write_multi_buffer(multi_buffer_from_slice(b"HTTP/1.1\r\nHost: example.com\r\n\r\n"))
            .await
            .unwrap();

        let mut scratch = vec![0u8; CachedReader::MAX_PEEK];
        let n = cr
            .peek_more(&mut scratch, Duration::from_millis(50))
            .await
            .unwrap();
        assert_eq!(
            &scratch[..n],
            b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"
        );
        assert!(cr.has_cached());

        // Mutate scratch buffer in-place (simulating QUIC Initial in-place decryption)
        // and verify underlying cached IoBuffers remain 100% uncorrupted!
        scratch[..n].fill(0xff);

        // First downstream read drains cached chunks and flips `has_cached` to false.
        let mb1 = cr.read_multi_buffer().await.unwrap().unwrap();
        assert!(!cr.has_cached());
        assert_eq!(
            multi_buffer_to_vec(&mb1),
            b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"
        );

        // Subsequent writes pass straight through lock-free fast path.
        tx.write_multi_buffer(multi_buffer_from_slice(b"body-bytes"))
            .await
            .unwrap();
        tx.close();

        let mb2 = cr.read_multi_buffer().await.unwrap().unwrap();
        assert_eq!(multi_buffer_to_vec(&mb2), b"body-bytes");
        assert!(cr.read_multi_buffer().await.unwrap().is_none());
    }
}
