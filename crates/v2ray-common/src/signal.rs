use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// Lock-free activity timer with instant half-close timeout tightening.
#[derive(Clone)]
pub struct ActivityTimer {
    inner: Arc<ActivityTimerInner>,
}

struct ActivityTimerInner {
    epoch: Instant,
    last_active_ms: AtomicU64,
    timeout_ms: AtomicU64,
    recalc: Notify,
    expired: CancellationToken,
}

impl ActivityTimer {
    pub fn spawn(initial_timeout: Duration, on_expire: CancellationToken) -> Self {
        let epoch = Instant::now();
        let inner = Arc::new(ActivityTimerInner {
            epoch,
            last_active_ms: AtomicU64::new(0),
            timeout_ms: AtomicU64::new(initial_timeout.as_millis() as u64),
            recalc: Notify::new(),
            expired: on_expire.clone(),
        });

        let runner = Arc::clone(&inner);
        tokio::spawn(async move {
            loop {
                let last = runner.last_active_ms.load(Ordering::Relaxed);
                let timeout = runner.timeout_ms.load(Ordering::Acquire);
                if timeout == 0 {
                    runner.expired.cancel();
                    break;
                }
                let now = runner.epoch.elapsed().as_millis() as u64;
                let elapsed = now.saturating_sub(last);
                if elapsed >= timeout {
                    runner.expired.cancel();
                    break;
                }
                let rem = Duration::from_millis(timeout - elapsed);
                tokio::select! {
                    biased;
                    () = runner.expired.cancelled() => break,
                    () = runner.recalc.notified() => continue,
                    () = tokio::time::sleep(rem) => continue,
                }
            }
        });

        Self { inner }
    }

    #[inline]
    pub fn update(&self) {
        let now = self.inner.epoch.elapsed().as_millis() as u64;
        self.inner.last_active_ms.store(now, Ordering::Relaxed);
    }

    #[inline]
    pub fn set_timeout(&self, timeout: Duration) {
        let now = self.inner.epoch.elapsed().as_millis() as u64;
        self.inner.last_active_ms.store(now, Ordering::Relaxed);
        self.inner
            .timeout_ms
            .store(timeout.as_millis() as u64, Ordering::Release);
        self.inner.recalc.notify_one();
    }

    #[inline]
    pub fn cancel(&self) {
        self.inner.expired.cancel();
    }
}
