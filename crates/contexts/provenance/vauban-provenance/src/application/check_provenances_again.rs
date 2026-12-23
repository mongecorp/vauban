//! `vauban maintain` checks again, once per trusted root, the SLSA provenances an earlier root
//! refused because it did not know their log or their authority.

use super::port::{
    AttestationError, CheckedAgainError, KeptDocuments, RefusedProvenances, SignatureChecks,
};

/// Checks each of them against the trusted root of `checks`, `batch` at a time; how many hold or
/// are refused for another reason now. One whose bundle is gone stays as it was judged.
pub async fn check_provenances_again(
    records: &impl RefusedProvenances,
    documents: &impl KeptDocuments,
    checks: &impl SignatureChecks,
    batch: usize,
) -> Result<u64, CheckedAgainError> {
    let mut changed = 0;
    let mut after = None;
    loop {
        let page = records
            .refused_provenances(checks.trusted_root(), after.as_ref(), batch)
            .await?;
        for refused in &page {
            let bundle = match documents.bundle(&refused.bundle).await {
                Ok(bundle) => bundle,
                Err(AttestationError::Missing(_)) => continue,
                Err(error) => return Err(error.into()),
            };
            let check = checks.checked_attestation(&bundle, &refused.subject).await;
            changed += u64::from(records.judge_provenance_again(refused, &check).await?);
        }
        if page.len() < batch {
            return Ok(changed);
        }
        after = page.into_iter().next_back();
    }
}
