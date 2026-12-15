use std::collections::BTreeMap;

use vauban_registry::contract::{ArtefactHoldings, Holding};
use vauban_storage::contract::Digest;

use super::port::{ExposureError, Exposures, RefreshExposure};
use crate::domain::HeldCount;

/// What an artefact counts toward, read from where the registry holds it now.
pub struct ExposureRefresh<H, E> {
    pub holdings: H,
    pub exposures: E,
}

impl<H: ArtefactHoldings, E: Exposures> RefreshExposure for ExposureRefresh<H, E> {
    async fn refresh_exposure(&self, digest: &str) -> Result<(), ExposureError> {
        self.exposures
            .refresh(&digest.parse::<Digest>()?, &self.holdings)
            .await
    }
}

/// The holdings, counted by the authority they are under.
pub fn counted_by_authority(held: &[Holding]) -> BTreeMap<uuid::Uuid, HeldCount> {
    let mut counts: BTreeMap<uuid::Uuid, HeldCount> = BTreeMap::new();
    for holding in held {
        let count = counts.entry(holding.authority).or_default();
        count.holdings += 1;
        count.released += i64::from(holding.is_released);
    }
    counts
}
