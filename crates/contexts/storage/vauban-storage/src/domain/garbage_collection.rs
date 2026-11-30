use std::time::Duration;

use crate::application::port::BlobLedger;
use crate::contract::{BlobStore, Digest};

/// What a collection reclaimed, and what it could not.
#[derive(Debug, Default)]
pub struct Collection {
    pub collected: Vec<Digest>,
    /// The blob a step failed for, none when the candidates could not be listed, and why.
    pub failures: Vec<(Option<Digest>, String)>,
}

/// Reclaims every blob unreferenced for longer than `grace` (SAD §6.6).
pub async fn collect_garbage(
    ledger: &impl BlobLedger,
    store: &impl BlobStore,
    grace: Duration,
) -> Collection {
    let cutoff = std::time::SystemTime::now() - grace;
    let mut collection = Collection::default();
    let candidates = match ledger.collectable(cutoff).await {
        Ok(candidates) => candidates,
        Err(error) => {
            collection.failures.push((None, error.to_string()));
            return collection;
        }
    };
    for digest in candidates {
        match collect(ledger, store, &digest, cutoff).await {
            Ok(true) => collection.collected.push(digest),
            Ok(false) => {}
            Err(reason) => collection.failures.push((Some(digest), reason)),
        }
    }
    collection
}

/// Claims, deletes and forgets one blob; false when a push referenced it in the meantime.
async fn collect(
    ledger: &impl BlobLedger,
    store: &impl BlobStore,
    digest: &Digest,
    cutoff: std::time::SystemTime,
) -> Result<bool, String> {
    if !ledger
        .claim(digest, cutoff)
        .await
        .map_err(|error| error.to_string())?
    {
        return Ok(false);
    }
    store
        .delete(digest)
        .await
        .map_err(|error| error.to_string())?;
    ledger
        .forget(digest)
        .await
        .map_err(|error| error.to_string())?;
    Ok(true)
}
