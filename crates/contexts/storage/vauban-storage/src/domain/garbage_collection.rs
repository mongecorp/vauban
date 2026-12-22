use std::time::{Duration, SystemTime};

use crate::application::port::{BlobLedger, BlobReferences};
use crate::contract::{BlobStore, Digest};

/// What a collection reclaimed, and what it could not.
#[derive(Debug, Default)]
pub struct Collection {
    pub collected: Vec<Digest>,
    /// The blob a step failed for, none when the candidates could not be listed, and why.
    pub failures: Vec<(Option<Digest>, String)>,
}

/// Reclaims every blob unreferenced for longer than `grace`; one that something references is given
/// back, whatever its count says.
pub async fn collect_garbage(
    ledger: &impl BlobLedger,
    references: &impl BlobReferences,
    store: &impl BlobStore,
    grace: Duration,
) -> Collection {
    let mut collection = Collection::default();
    match ledger.claimed_yet_counted().await {
        Ok(claimed) => {
            for digest in claimed {
                if let Err(reason) = given_back(ledger, references, store, &digest).await {
                    collection.failures.push((Some(digest), reason));
                }
            }
        }
        Err(error) => collection.failures.push((None, error.to_string())),
    }
    let cutoff = SystemTime::now() - grace;
    let candidates = match ledger.collectable(cutoff).await {
        Ok(candidates) => candidates,
        Err(error) => {
            collection.failures.push((None, error.to_string()));
            return collection;
        }
    };
    for digest in candidates {
        match collect(ledger, references, store, &digest, cutoff).await {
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
    references: &impl BlobReferences,
    store: &impl BlobStore,
    digest: &Digest,
    cutoff: SystemTime,
) -> Result<bool, String> {
    if !ledger.claim(digest, cutoff).await.map_err(said)? {
        return Ok(false);
    }
    let holders = match references.holders(digest).await {
        Ok(holders) => holders,
        Err(error) => {
            if store.exists(digest).await.map_err(said)? {
                ledger.release(digest).await.map_err(said)?;
            }
            return Err(error.to_string());
        }
    };
    if !holders.is_empty() {
        given_back(ledger, references, store, digest).await?;
        let holders = holders.join(", ");
        return Err(format!("counted as unreferenced, yet held by {holders}"));
    }
    store.delete(digest).await.map_err(said)?;
    ledger.forget(digest).await.map_err(said)?;
    Ok(true)
}

/// Takes back the claim on a blob something references, unless its bytes are gone already.
async fn given_back(
    ledger: &impl BlobLedger,
    references: &impl BlobReferences,
    store: &impl BlobStore,
    digest: &Digest,
) -> Result<(), String> {
    if store.exists(digest).await.map_err(said)? {
        return ledger.release(digest).await.map_err(said);
    }
    let holders = references.holders(digest).await.map_err(said)?.join(", ");
    Err(format!(
        "its content is gone, yet it is held by {holders}: push it there again"
    ))
}

fn said(error: impl std::fmt::Display) -> String {
    error.to_string()
}
