//! Pulls held in memory and written in batches, so a pull never waits on the database.

use std::collections::HashSet;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use vauban_storage::contract::Digest;

use super::port::{PullLog, PullLogError};
use crate::domain::RepositoryName;

const UNPOISONED: &str = "no thread panics while holding the pulled manifests";

/// The manifests pulled since the last flush, each once.
#[derive(Debug, Default)]
pub struct PulledManifests(Mutex<HashSet<(RepositoryName, Digest)>>);

impl PulledManifests {
    pub fn record(&self, repository: RepositoryName, digest: Digest) {
        self.0
            .lock()
            .expect(UNPOISONED)
            .insert((repository, digest));
    }

    /// Everything held, leaving nothing behind.
    pub fn drain(&self) -> Vec<(RepositoryName, Digest)> {
        self.0.lock().expect(UNPOISONED).drain().collect()
    }

    fn restore(&self, pulled: Vec<(RepositoryName, Digest)>) {
        self.0.lock().expect(UNPOISONED).extend(pulled);
    }
}

/// Writes what was pulled since the last flush; what could not be written is held for the next.
pub async fn flush_pulls(pulled: &PulledManifests, log: &impl PullLog) -> Result<(), PullLogError> {
    let held = pulled.drain();
    if held.is_empty() {
        return Ok(());
    }
    if let Err(error) = log.record_pulled(&held).await {
        pulled.restore(held);
        return Err(error);
    }
    Ok(())
}

/// Flushes every `period` until `stopping` completes, then once more, so a clean stop loses no
/// pull it held.
pub async fn keep_flushing(
    pulled: &PulledManifests,
    log: &impl PullLog,
    period: Duration,
    stopping: impl Future<Output = ()>,
) {
    tokio::pin!(stopping);
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    loop {
        tokio::select! {
            () = &mut stopping => break,
            _ = ticks.tick() => flush_logged(pulled, log).await,
        }
    }
    flush_logged(pulled, log).await;
}

async fn flush_logged(pulled: &PulledManifests, log: &impl PullLog) {
    if let Err(error) = flush_pulls(pulled, log).await {
        tracing::warn!(%error, "the pulls held could not be written; kept for the next flush");
    }
}
