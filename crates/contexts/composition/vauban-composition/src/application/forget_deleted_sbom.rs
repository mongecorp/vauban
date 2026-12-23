use vauban_registry::contract::{ArtefactHoldings, HoldingsError};
use vauban_storage::contract::Digest;

use super::port::{CompositionRecords, RecordsError};

#[derive(Debug, thiserror::Error)]
pub enum ForgetError {
    #[error(transparent)]
    Holdings(#[from] HoldingsError),
    #[error(transparent)]
    Records(#[from] RecordsError),
}

/// Forgets `sbom` as supplied once no repository holds it any more; while one does, nothing changes.
pub async fn forget_deleted_sbom(
    holdings: &impl ArtefactHoldings,
    records: &impl CompositionRecords,
    sbom: &Digest,
) -> Result<(), ForgetError> {
    let subjects = records.supplied_by(sbom).await?;
    if subjects.is_empty() || !holdings.held(std::slice::from_ref(sbom)).await?.is_empty() {
        return Ok(());
    }
    let mut held: Vec<(Digest, String)> = Vec::new();
    for holding in holdings.held(&subjects).await? {
        if held.iter().all(|(subject, _)| *subject != holding.digest) {
            held.push((holding.digest, holding.repository));
        }
    }
    records.forget_supplied(sbom, &held).await?;
    Ok(())
}
