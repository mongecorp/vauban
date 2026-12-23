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

/// Reads again `batch` bundles at a time, going on from where the last run stopped, and keeps as
/// made with a key each one that is; how many it kept so. A second pass follows the first a day
/// after it began, for what an older `work` kept meanwhile, and none after that. A bundle that
/// cannot be read is passed over.
pub async fn tell_apart_key_bundles(
    kept: &impl BundlesKeptBefore,
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    batch: usize,
    now: OffsetDateTime,
) -> Result<u64, CheckedAgainError> {
    let Some(mut reading) = reading_to_go_on_with(kept, now).await? else {
        return Ok(0);
    };
    let mut told_apart = 0;
    loop {
        let page = kept.refused_before(reading.after.as_ref(), batch).await?;
        for refused in &page {
            if is_made_with_a_key(documents, checks, refused).await {
                told_apart += u64::from(kept.tell_apart_as_made_with_a_key(refused).await?);
            }
        }
        reading.after = page.last().map(|last| KeyCheckedUpTo {
            artefact: last.subject.to_string(),
            signature: last.signature.to_string(),
        });
        reading.is_done = page.len() < batch;
        kept.keep_key_bundle_reading(&reading).await?;
        if reading.is_done {
            return Ok(told_apart);
        }
    }
}

async fn is_made_with_a_key(
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    refused: &RefusedSignature,
) -> bool {
    let bundle = match documents.bundle(&refused.document).await {
        Ok(bundle) => bundle,
        Err(AttestationError::Missing(_)) => return false,
        Err(error) => {
            tracing::warn!(signature = %refused.signature, %error, "a bundle kept before is not read again");
            return false;
        }
    };
    checks
        .checked(&bundle, &refused.subject)
        .await
        .is_some_and(|check| check.outcome == Err(SignatureRefusal::SignedWithAKey))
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
