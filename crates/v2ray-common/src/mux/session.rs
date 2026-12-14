use crate::net::{Destination, Network};
use crate::pipe::{PipeReader, PipeWriter};
use parking_lot::RwLock;
use std::collections::HashMap;

#[derive(Clone)]
pub struct MuxSubSession {
    pub id: u16,
    pub network: Network,
    pub target: Option<Destination>,
    pub input: PipeReader,
    pub output: PipeWriter,
}

struct SessionManagerInner {
    sessions: HashMap<u16, MuxSubSession>,
    total_count: u32,
    next_id: u16,
    closed: bool,
}

/// Thread-safe Mux sub-session table mirroring Go `common/mux/session.go:SessionManager`.
pub struct SessionManager {
    inner: RwLock<SessionManagerInner>,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(SessionManagerInner {
                sessions: HashMap::with_capacity(16),
                total_count: 0,
                next_id: 0,
                closed: false,
            }),
        }
    }

    #[inline]
    pub fn closed(&self) -> bool {
        self.inner.read().closed
    }

    #[inline]
    pub fn size(&self) -> usize {
        self.inner.read().sessions.len()
    }

    #[inline]
    pub fn count(&self) -> u32 {
        self.inner.read().total_count
    }

    pub fn allocate(
        &self,
        network: Network,
        target: Option<Destination>,
        input: PipeReader,
        output: PipeWriter,
    ) -> Option<MuxSubSession> {
        let mut g = self.inner.write();
        if g.closed || g.sessions.len() >= u16::MAX as usize {
            return None;
        }
        // Find next unused non-zero u16 ID (starting at 1 like Go `m.count++`)
        for _ in 0..=u16::MAX {
            g.next_id = g.next_id.wrapping_add(1);
            if g.next_id == 0 {
                g.next_id = 1;
            }
            if !g.sessions.contains_key(&g.next_id) {
                let id = g.next_id;
                g.total_count = g.total_count.saturating_add(1);
                let sub = MuxSubSession {
                    id,
                    network,
                    target,
                    input,
                    output,
                };
                g.sessions.insert(id, sub.clone());
                return Some(sub);
            }
        }
        None
    }

    pub fn insert(&self, sub: MuxSubSession) -> bool {
        let mut g = self.inner.write();
        if g.closed {
            return false;
        }
        g.total_count = g.total_count.saturating_add(1);
        g.sessions.insert(sub.id, sub);
        true
    }

    pub fn get(&self, id: u16) -> Option<MuxSubSession> {
        let g = self.inner.read();
        if g.closed {
            return None;
        }
        g.sessions.get(&id).cloned()
    }

    pub fn remove(&self, id: u16) -> Option<MuxSubSession> {
        let mut g = self.inner.write();
        if g.closed {
            return None;
        }
        g.sessions.remove(&id)
    }

    pub fn close_session(&self, id: u16, interrupt_error: bool) {
        if let Some(sub) = self.remove(id) {
            if interrupt_error {
                sub.input.interrupt();
                sub.output.interrupt();
            } else {
                sub.output.close();
            }
        }
    }

    pub fn close_if_no_session(&self) -> bool {
        let mut g = self.inner.write();
        if g.closed {
            return true;
        }
        if !g.sessions.is_empty() {
            return false;
        }
        g.closed = true;
        true
    }

    pub fn close_all(&self) {
        let drained: Vec<MuxSubSession> = {
            let mut g = self.inner.write();
            if g.closed {
                return;
            }
            g.closed = true;
            g.sessions.drain().map(|(_, s)| s).collect()
        };
        for s in drained {
            s.output.close();
            s.input.interrupt();
        }
    }
}
