use vauban_registry::contract::{ArtefactHoldings, HoldingsError};
use vauban_storage::contract::Digest;

use super::port::{CompositionRecords, RecordsError};
use super::settle_supplied_sbom::held_once;

#[derive(Debug, thiserror::Error)]
pub enum AnnounceError {
    #[error(transparent)]
    Holdings(#[from] HoldingsError),
    #[error(transparent)]
    Records(#[from] RecordsError),
}

/// Announces the subjects `sbom` is supplied for again once its provenance moved to `revision`, as
/// its signature may now stand for it.
pub async fn announce_signed_sbom(
    holdings: &impl ArtefactHoldings,
    records: &impl CompositionRecords,
    sbom: &Digest,
    revision: i64,
) -> Result<(), AnnounceError> {
    let subjects = records.supplied_by(sbom).await?;
    if subjects.is_empty() {
        return Ok(());
    }
    let held = held_once(holdings, &subjects).await?;
    records.announce_signed(sbom, revision, &held).await?;
    Ok(())
}
