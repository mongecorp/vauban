use vauban_registry::contract::{ArtefactHoldings, HoldingsError};
use vauban_storage::contract::Digest;

use super::port::{CompositionRecords, RecordsError, SupplySettling};

#[derive(Debug, thiserror::Error)]
pub enum SettleError {
    #[error(transparent)]
    Holdings(#[from] HoldingsError),
    #[error(transparent)]
    Records(#[from] RecordsError),
}

/// Settles whether `sbom` is still supplied from whether a repository holds it now: deleted where
/// none does, supplied again where one does, whichever delivery came first.
pub async fn settle_supplied_sbom(
    holdings: &impl ArtefactHoldings,
    records: &impl CompositionRecords,
    sbom: &Digest,
) -> Result<(), SettleError> {
    let settling = records.settling(sbom).await?;
    if settling.subjects().is_empty() {
        return Ok(());
    }
    let is_held = !holdings.held(std::slice::from_ref(sbom)).await?.is_empty();
    let held = held_once(holdings, settling.subjects()).await?;
    settling.settle(is_held, &held).await?;
    Ok(())
}

/// Each of `subjects` held somewhere, with one repository holding it.
pub(super) async fn held_once(
    holdings: &impl ArtefactHoldings,
    subjects: &[Digest],
) -> Result<Vec<(Digest, String)>, HoldingsError> {
    let mut held: Vec<(Digest, String)> = Vec::new();
    for holding in holdings.held(subjects).await? {
        if held.iter().all(|(subject, _)| *subject != holding.digest) {
            held.push((holding.digest, holding.repository));
        }
    }
    Ok(held)
}
