//! A signature made with a key is checked against each key a trust in force declares: at its push,
//! and a page at a time once a repository declared anew whom it trusts.

use super::port::{
    AttestationError, CheckedAgainError, KeptDocuments, KeyCheck, KeyCheckPages, KeySignatures,
    KeySigned, RefusedSignature, SignatureChecks,
};
use crate::contract::KeyCheckedUpTo;
use crate::domain::{Assurance, described};

/// Checks `batch` signatures made with a key, those after `after`, against each key in force they
/// were not checked against, and asks for the next page when this one was full.
pub async fn check_with_keys(
    records: &impl KeySignatures,
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    pages: &impl KeyCheckPages,
    after: Option<&KeyCheckedUpTo>,
    batch: usize,
) -> Result<(), CheckedAgainError> {
    let keys = fingerprinted(records.keys_in_force().await?);
    let page = records.signed_with_a_key(after, batch).await?;
    for (signature, checked) in &page {
        let unchecked: Vec<&(String, String)> = keys
            .iter()
            .filter(|(_, fingerprint)| !checked.contains(fingerprint))
            .collect();
        if unchecked.is_empty() {
            continue;
        }
        let found = match checked_with(documents, checks, signature, &unchecked).await {
            Ok(Some(found)) => found,
            Ok(None) | Err(AttestationError::Missing(_)) => not_made_with(&unchecked),
            Err(error) => return Err(error.into()),
        };
        records
            .keep_key_checks(&signature.subject, &signature.signature, &found)
            .await?;
    }
    match page.last() {
        Some((last, _)) if page.len() == batch => {
            let last = KeyCheckedUpTo {
                artefact: last.subject.to_string(),
                signature: last.signature.to_string(),
            };
            Ok(pages.continue_after(&last).await?)
        }
        _ => Ok(()),
    }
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
