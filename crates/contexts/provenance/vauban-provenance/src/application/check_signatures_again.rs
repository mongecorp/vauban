//! `vauban maintain` checks again, once per trusted root, the signatures an earlier root refused
//! because it did not know their log or their authority.

use super::port::{
    AttestationError, CheckedAgainError, KeptDocuments, RefusedSignature, RefusedSignatures,
    SignatureCheck, SignatureChecks,
};
use crate::domain::Assurance;

/// Checks each of them against the trusted root of `checks`, `batch` at a time; how many hold or
/// are refused for another reason now. One whose document is gone stays as it was judged.
pub async fn check_signatures_again(
    records: &impl RefusedSignatures,
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    batch: usize,
) -> Result<u64, CheckedAgainError> {
    let mut changed = 0;
    let mut after = None;
    loop {
        let page = records
            .refused_as_unknown(checks.trusted_root(), after.as_ref(), batch)
            .await?;
        for refused in &page {
            match checked_again(documents, checks, refused).await {
                Ok(Some(check)) => {
                    changed += u64::from(records.judge_again(refused, &check).await?);
                }
                Ok(None) | Err(AttestationError::Missing(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if page.len() < batch {
            return Ok(changed);
        }
        after = page.into_iter().next_back();
    }
}

/// What `refused` comes to now; none when its document no longer reads as a signature.
async fn checked_again(
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    refused: &RefusedSignature,
) -> Result<Option<SignatureCheck>, AttestationError> {
    let RefusedSignature {
        subject,
        signature,
        document,
        assurance,
    } = refused;
    match assurance {
        Assurance::InclusionProof => {
            let bundle = documents.bundle(document).await?;
            Ok(checks.checked(&bundle, subject).await)
        }
        Assurance::SignedPromise => {
            let signed = documents
                .signature_under_tag(subject, signature, document)
                .await?;
            Ok(match signed {
                Some(signed) => Some(checks.checked_under_tag(&signed).await),
                None => None,
            })
        }
    }
}
