//! `vauban maintain` reads again the bundles kept before a bundle made with a key was told apart,
//! and keeps those made with a key as such, so they are checked against the keys trusts declare.

use time::OffsetDateTime;

use super::SECOND_PASS_AFTER;
use super::port::{
    AttestationError, BundlesKeptBefore, CheckedAgainError, KeptDocuments, KeyBundleReading, Pass,
    RecordsError, RefusedSignature, SignatureChecks,
};
use crate::contract::KeyCheckedUpTo;
use crate::domain::SignatureRefusal;

/// What `vauban maintain` comes to reading again the bundles kept before.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyBundlesToldApart {
    pub told_apart: u64,
    /// Those the store could not serve: the next run reads on from the last page read before the
    /// first of them.
    pub left: u64,
}

/// Reads again `batch` bundles at a time, going on from where the last run stopped, and keeps as
/// made with a key each one that is. A second pass follows the first a day after it began, for
/// what an older `work` kept meanwhile, and none after that. A bundle gone or unreadable is passed
/// over; while the store cannot serve one, the pass reads on, keeps its place before it, and is
/// left undone for the next run, even one cut short.
pub async fn tell_apart_key_bundles(
    kept: &impl BundlesKeptBefore,
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    batch: usize,
    now: OffsetDateTime,
) -> Result<KeyBundlesToldApart, CheckedAgainError> {
    let mut run = KeyBundlesToldApart::default();
    let Some(mut reading) = reading_to_go_on_with(kept, now).await? else {
        return Ok(run);
    };
    let mut read_up_to = reading.after.clone();
    loop {
        let page = kept.refused_before(read_up_to.as_ref(), batch).await?;
        for refused in &page {
            match is_made_with_a_key(documents, checks, refused).await {
                Ok(true) => {
                    run.told_apart += u64::from(kept.tell_apart_as_made_with_a_key(refused).await?);
                }
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(signature = %refused.signature, %error, "a bundle kept before is left to the next run");
                    run.left += 1;
                }
            }
        }
        if let Some(last) = page.last() {
            read_up_to = Some(KeyCheckedUpTo {
                artefact: last.subject.to_string(),
                signature: last.signature.to_string(),
            });
        }
        if run.left == 0 {
            reading.after.clone_from(&read_up_to);
        }
        let is_last_page = page.len() < batch;
        reading.is_done = is_last_page && run.left == 0;
        kept.keep_key_bundle_reading(&reading).await?;
        if is_last_page {
            return Ok(run);
        }
    }
}

/// Whether the bundle of `refused` is made with a key; the store's error while it cannot serve it.
async fn is_made_with_a_key(
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    refused: &RefusedSignature,
) -> Result<bool, AttestationError> {
    let bundle = match documents.bundle(&refused.document).await {
        Ok(bundle) => bundle,
        Err(AttestationError::Missing(_)) => return Ok(false),
        Err(error @ AttestationError::StoreUnavailable(_)) => return Err(error),
        Err(error) => {
            tracing::warn!(signature = %refused.signature, %error, "a bundle kept before is not read again");
            return Ok(false);
        }
    };
    Ok(checks
        .checked(&bundle, &refused.subject)
        .await
        .is_some_and(|check| check.outcome == Err(SignatureRefusal::SignedWithAKey)))
}

/// The pass under way, a new one when one is due; none when none is.
async fn reading_to_go_on_with(
    kept: &impl BundlesKeptBefore,
    now: OffsetDateTime,
) -> Result<Option<KeyBundleReading>, RecordsError> {
    Ok(match kept.key_bundle_reading().await? {
        None => Some(KeyBundleReading {
            began_at: now,
            pass: Pass::First,
            after: None,
            is_done: false,
        }),
        Some(reading) if !reading.is_done => Some(reading),
        Some(reading)
            if reading.pass == Pass::First && now >= reading.began_at + SECOND_PASS_AFTER =>
        {
            Some(KeyBundleReading {
                pass: Pass::Second,
                after: None,
                is_done: false,
                ..reading
            })
        }
        Some(_) => None,
    })
}
