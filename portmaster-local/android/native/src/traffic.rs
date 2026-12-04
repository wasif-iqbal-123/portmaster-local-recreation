use serde::Serialize;
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::atomic::{AtomicU64, AtomicU8, Ordering::Relaxed},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

pub const CONNECTION_LIMIT: usize = 160;
const HISTORY_LIMIT: usize = CONNECTION_LIMIT + 120;

static TRAFFIC: Mutex<VecDeque<Arc<Record>>> = Mutex::new(VecDeque::new());
static SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, PartialEq)]
pub enum Outcome {
    Open = 0,
    Closed,
    Blocked,
    Failed,
}

pub struct Record {
    id: u64,
    protocol: &'static str,
    local: SocketAddr,
    remote: SocketAddr,
    domain: Option<String>,
    started: u64,
    out: AtomicU64,
    incoming: AtomicU64,
    state: AtomicU8,
}

pub struct Session(Arc<Record>);

impl Session {
    pub fn open(
        protocol: &'static str,
        local: SocketAddr,
        remote: SocketAddr,
        domain: Option<String>,
    ) -> Self {
        let record = Arc::new(Record {
            id: SEQUENCE.fetch_add(1, Relaxed),
            protocol,
            local,
            remote,
            domain,
            started: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            out: AtomicU64::new(0),
            incoming: AtomicU64::new(0),
            state: AtomicU8::new(Outcome::Open as u8),
        });
        let mut history = TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
        if history.len() >= HISTORY_LIMIT {
            let vacant = history
                .iter()
                .rposition(|r| r.state.load(Relaxed) != Outcome::Open as u8);
            let oldest = history.len() - 1;
            history.remove(vacant.unwrap_or(oldest));
        }
        history.push_front(record.clone());
        Self(record)
    }

    pub fn sent(&self, bytes: usize) {
        self.0.out.fetch_add(bytes as u64, Relaxed);
    }
    pub fn received(&self, bytes: usize) {
        self.0.incoming.fetch_add(bytes as u64, Relaxed);
    }
    pub fn finish(&self, outcome: Outcome) {
        self.0.state.store(outcome as u8, Relaxed);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.0.state.compare_exchange(
            Outcome::Open as u8,
            Outcome::Closed as u8,
            Relaxed,
            Relaxed,
        );
    }
}

#[derive(Serialize)]
pub struct Summary {
    id: u64,
    protocol: &'static str,
    local: SocketAddr,
    remote: SocketAddr,
    domain: Option<String>,
    started: u64,
    out_bytes: u64,
    in_bytes: u64,
    state: &'static str,
}

pub fn snapshot() -> Vec<Summary> {
    TRAFFIC
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|row| Summary {
            id: row.id,
            protocol: row.protocol,
            local: row.local,
            remote: row.remote,
            domain: row.domain.clone(),
            started: row.started,
            out_bytes: row.out.load(Relaxed),
            in_bytes: row.incoming.load(Relaxed),
            state: match row.state.load(Relaxed) {
                0 => "Open",
                1 => "Closed",
                2 => "Blocked",
                _ => "Failed",
            },
        })
        .collect()
}
