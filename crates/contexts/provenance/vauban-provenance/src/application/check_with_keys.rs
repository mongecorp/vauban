//! A signature made with a key is checked against each key a trust in force declares: at its push,
//! and a page at a time once a repository declared anew whom it trusts.

use super::port::{
    AttestationError, CheckedAgainError, KeptDocuments, KeyCheck, KeyCheckPages, KeySignatures,
    KeySigned, RefusedSignature, SignatureChecks,
};
use crate::contract::KeyCheckedUpTo;
use crate::domain::{Assurance, described};

/// Checks `batch` signatures made with a key, those after `after`, against each key in force they
/// were not checked against, and asks for the next page when this one was full. A document that
/// cannot be read holds back none after it: the page goes on, the next is asked for, then the
/// failure is told.
pub async fn check_with_keys(
    records: &impl KeySignatures,
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    pages: &impl KeyCheckPages,
    after: Option<&KeyCheckedUpTo>,
    batch: usize,
) -> Result<(), CheckedAgainError> {
    let page = checked_page(records, documents, checks, after, batch).await?;
    if let Some(last) = page.last.as_ref().filter(|_| page.is_full) {
        pages.continue_after(last).await?;
    }
    match page.failed.into_iter().next() {
        Some(failed) => Err(failed.into()),
        None => Ok(()),
    }
}

/// What `vauban maintain` comes to checking every signature made with a key not yet checked
/// against each key in force.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyChecksSwept {
    pub checked: u64,
    /// Those whose document could not be read: the next run takes them up.
    pub failed: u64,
}

/// Checks, `batch` at a time, every signature made with a key against each key in force it was
/// not checked against: those kept before a key was declared, or while an older `work` took the
/// push or the trust change.
pub async fn check_unchecked_with_keys(
    records: &impl KeySignatures,
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    batch: usize,
) -> Result<KeyChecksSwept, CheckedAgainError> {
    let mut swept = KeyChecksSwept::default();
    let mut after = None;
    loop {
        let page = checked_page(records, documents, checks, after.as_ref(), batch).await?;
        swept.checked += page.checked;
        swept.failed += u64::try_from(page.failed.len()).unwrap_or(u64::MAX);
        match page.last {
            Some(last) if page.is_full => after = Some(last),
            _ => return Ok(swept),
        }
    }
}

/// One page checked: how many were, those whose document could not be read, and the last.
struct PageChecked {
    checked: u64,
    failed: Vec<AttestationError>,
    last: Option<KeyCheckedUpTo>,
    is_full: bool,
}

async fn checked_page(
    records: &impl KeySignatures,
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    after: Option<&KeyCheckedUpTo>,
    batch: usize,
) -> Result<PageChecked, CheckedAgainError> {
    let keys = fingerprinted(records.keys_in_force().await?);
    let fingerprints: Vec<String> = keys
        .iter()
        .map(|(_, fingerprint)| fingerprint.clone())
        .collect();
    let page = records
        .signed_with_a_key(&fingerprints, after, batch)
        .await?;
    let mut checked = PageChecked {
        checked: 0,
        failed: Vec::new(),
        last: page.last().map(|(last, _)| KeyCheckedUpTo {
            artefact: last.subject.to_string(),
            signature: last.signature.to_string(),
        }),
        is_full: page.len() == batch,
    };
    for (signature, kept) in &page {
        let unchecked: Vec<&(String, String)> = keys
            .iter()
            .filter(|(_, fingerprint)| !kept.contains(fingerprint))
            .collect();
        if unchecked.is_empty() {
            continue;
        }
        let found = match checked_with(documents, checks, signature, &unchecked).await {
            Ok(Some(found)) => found,
            Ok(None) | Err(AttestationError::Missing(_)) => not_made_with(&unchecked),
            Err(error) => {
                tracing::warn!(signature = %signature.signature, %error, "a signature made with a key is left to check later");
                checked.failed.push(error);
                continue;
            }
        };
        records
            .keep_key_checks(&signature.subject, &signature.signature, &found)
            .await?;
        checked.checked += 1;
    }
    Ok(checked)
}

/// What checking `signed` against each of `keys` comes to.
pub(super) fn key_checks(
    checks: &impl SignatureChecks,
    signed: &KeySigned<'_>,
    keys: &[&(String, String)],
) -> Vec<KeyCheck> {
    keys.iter()
        .map(|(key, fingerprint)| KeyCheck {
            key_fingerprint: fingerprint.clone(),
            is_verified: checks.is_signed_with(signed, key),
        })
        .collect()
}

/// What a signature whose document is gone, or no longer carries it, comes to against `keys`: made
/// with none of them, so that it is never left under way.
fn not_made_with(keys: &[&(String, String)]) -> Vec<KeyCheck> {
    keys.iter()
        .map(|(_, fingerprint)| KeyCheck {
            key_fingerprint: fingerprint.clone(),
            is_verified: false,
        })
        .collect()
}

/// Each key that a signature can be checked against, beside its fingerprint.
pub(super) fn fingerprinted(keys: Vec<String>) -> Vec<(String, String)> {
    keys.into_iter()
        .filter_map(|key| described(&key).map(|description| (key, description.fingerprint)))
        .collect()
}

/// None when the document no longer carries the signature.
async fn checked_with(
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    refused: &RefusedSignature,
    keys: &[&(String, String)],
) -> Result<Option<Vec<KeyCheck>>, AttestationError> {
    let RefusedSignature {
        subject,
        signature,
        document,
        assurance,
    } = refused;
    match assurance {
        Assurance::InclusionProof => {
            let bundle = documents.bundle(document).await?;
            let signed = KeySigned::Bundle {
                bundle: &bundle,
                subject,
            };
            Ok(Some(key_checks(checks, &signed, keys)))
        }
        Assurance::SignedPromise => {
            let signed = documents
                .signature_under_tag(subject, signature, document)
                .await?;
            Ok(signed.map(|signed| key_checks(checks, &KeySigned::UnderTag(&signed), keys)))
        }
    }
}
