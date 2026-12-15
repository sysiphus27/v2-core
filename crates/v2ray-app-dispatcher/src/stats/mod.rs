use std::sync::Arc;
use v2ray_common::{multi_buffer_len, pipe, MultiBuffer, PipeOptions, PipeReader, PipeWriter, V2Result};
use v2ray_core::{AtomicStatsCounter, StatsManager};

/// Wraps a `PipeWriter` to atomically accumulate `MultiBuffer` byte lengths into an `AtomicStatsCounter`
/// (mirrors Go `app/dispatcher/stats.go:SizeStatWriter`).
#[derive(Clone)]
pub struct SizeStatWriter {
    writer: PipeWriter,
    counter: Arc<AtomicStatsCounter>,
}

impl SizeStatWriter {
    pub fn new(writer: PipeWriter, counter: Arc<AtomicStatsCounter>) -> Self {
        Self { writer, counter }
    }

    pub async fn write_multi_buffer(&self, mb: MultiBuffer) -> V2Result<()> {
        let bytes = multi_buffer_len(&mb) as i64;
        self.writer.write_multi_buffer(mb).await?;
        if bytes > 0 {
            self.counter.add(bytes);
        }
        Ok(())
    }

    pub fn close(&self) {
        self.writer.close();
    }

    pub fn interrupt(&self) {
        self.writer.interrupt();
    }

    pub async fn closed_or_errored(&self) {
        self.writer.closed_or_errored().await;
    }
}

/// Get an existing stats counter by `name` or register a new one initialized at `0`.
pub fn get_or_register_counter(
    stats: &dyn StatsManager,
    name: &str,
) -> Option<Arc<AtomicStatsCounter>> {
    stats
        .get_counter(name)
        .or_else(|| stats.register_counter(name).ok())
}

/// Create a `(PipeReader, PipeWriter)` pair metered by `counter` if `Some`, or a zero-overhead
/// direct `pipe(opts)` when `counter` is `None`.
pub fn metered_pipe(
    opts: PipeOptions,
    counter: Option<Arc<AtomicStatsCounter>>,
) -> (PipeReader, PipeWriter) {
    let Some(counter) = counter else {
        return pipe(opts);
    };

    let (in_rx, in_tx) = pipe(opts);
    let (out_rx, out_tx) = pipe(opts);
    let stat_writer = SizeStatWriter::new(out_tx, counter);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = stat_writer.closed_or_errored() => {
                    in_rx.interrupt();
                    return;
                }
                res = in_rx.read_multi_buffer() => {
                    match res {
                        Ok(Some(mb)) => {
                            if stat_writer.write_multi_buffer(mb).await.is_err() {
                                in_rx.interrupt();
                                return;
                            }
                        }
                        Ok(None) => {
                            stat_writer.close();
                            return;
                        }
                        Err(_) => {
                            stat_writer.interrupt();
                            return;
                        }
                    }
                }
            }
        }
    });

    (out_rx, in_tx)
}
