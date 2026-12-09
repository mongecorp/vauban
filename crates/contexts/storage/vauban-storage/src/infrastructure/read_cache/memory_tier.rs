//! The memory tier: a fixed budget of small, hot entries — manifests in practice.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::contract::Digest;

pub(super) struct MemoryTier {
    size: u64,
    ledger: Mutex<Ledger>,
    evictions: AtomicU64,
}

#[derive(Default)]
struct Ledger {
    held: u64,
    clock: u64,
    entries: HashMap<Digest, (Arc<[u8]>, u64)>,
    recency: BTreeMap<u64, Digest>,
}

impl MemoryTier {
    pub(super) fn new(size: u64) -> Self {
        Self {
            size,
            ledger: Mutex::default(),
            evictions: AtomicU64::default(),
        }
    }

    pub(super) fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }

    pub(super) fn held(&self) -> u64 {
        self.lock().held
    }

    pub(super) fn admits(&self, size: u64) -> bool {
        size <= self.size / super::ADMISSION_SHARE
    }

    /// The entry's bytes, marking it as the most recently used.
    pub(super) fn get(&self, digest: &Digest) -> Option<Arc<[u8]>> {
        let mut ledger = self.lock();
        ledger.clock += 1;
        let clock = ledger.clock;
        let (bytes, used_at) = ledger.entries.get_mut(digest)?;
        let (bytes, previous) = (bytes.clone(), std::mem::replace(used_at, clock));
        ledger.recency.remove(&previous);
        ledger.recency.insert(clock, digest.clone());
        Some(bytes)
    }

    /// Keeps verified bytes, evicting the least recently used until they fit.
    pub(super) fn insert(&self, digest: &Digest, bytes: Arc<[u8]>) {
        let size = bytes.len() as u64;
        let mut ledger = self.lock();
        if ledger.entries.contains_key(digest) {
            return;
        }
        while ledger.held + size > self.size {
            let Some((_, evicted)) = ledger.recency.pop_first() else {
                return;
            };
            if let Some((bytes, _)) = ledger.entries.remove(&evicted) {
                ledger.held -= bytes.len() as u64;
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
        ledger.clock += 1;
        let clock = ledger.clock;
        ledger.held += size;
        ledger.recency.insert(clock, digest.clone());
        ledger.entries.insert(digest.clone(), (bytes, clock));
    }

    pub(super) fn discard(&self, digest: &Digest) {
        let mut ledger = self.lock();
        if let Some((bytes, used_at)) = ledger.entries.remove(digest) {
            ledger.held -= bytes.len() as u64;
            ledger.recency.remove(&used_at);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger
            .lock()
            .expect("the ledger is never left half-updated")
    }
}
