use std::collections::BTreeSet;

use vauban_identity_contract::Caller;
use vauban_registry::contract::{ArtefactHoldings, Holding};
use vauban_storage::contract::Digest;

use super::port::RepositoryReading;
use crate::contract::{Lineage, LineageError, Placement};

/// How many placements a page reads before hiding what its caller may not read.
pub const LINEAGE_PAGE: u32 = 100;

/// A page of the lineage as its caller may see it, and the placement the next page follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineagePage {
    pub placements: Vec<HeldPlacement>,
    /// Present whenever the page read a full page, even if hiding left none of it.
    pub next: Option<Placement>,
}

/// A placement, and the repositories its caller may read that hold its artefact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldPlacement {
    pub placement: Placement,
    pub holdings: Vec<Holding>,
}

#[derive(Debug, thiserror::Error)]
pub enum LineageLookupError {
    #[error("not a package url: {0}")]
    NotAPurl(String),
    #[error("the lineage is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl From<LineageError> for LineageLookupError {
    fn from(error: LineageError) -> Self {
        match error {
            LineageError::NotAPurl(purl) => Self::NotAPurl(purl),
            LineageError::Unavailable(error) => Self::Unavailable(error),
        }
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> LineageLookupError {
    LineageLookupError::Unavailable(Box::new(error))
}

/// The page of placements after `after`, each with the holdings its caller may read; an artefact
/// held only where the caller may not read leaves no trace (VFR-10, D-38).
pub async fn lineage_page(
    lineage: &impl Lineage,
    holdings: &impl ArtefactHoldings,
    reading: &impl RepositoryReading,
    caller: &Caller,
    purl: &str,
    after: Option<&Placement>,
) -> Result<LineagePage, LineageLookupError> {
    let page = lineage.containing(purl, after, LINEAGE_PAGE).await?;
    let next = (page.len() == LINEAGE_PAGE as usize)
        .then(|| page.last().cloned())
        .flatten();
    let readable = readable_holdings(&page, holdings, reading, caller).await?;
    let placements = page
        .into_iter()
        .filter_map(|placement| {
            let holdings: Vec<Holding> = readable
                .iter()
                .filter(|holding| holding.digest.to_string() == placement.artefact)
                .cloned()
                .collect();
            (!holdings.is_empty()).then_some(HeldPlacement {
                placement,
                holdings,
            })
        })
        .collect();
    Ok(LineagePage { placements, next })
}

async fn readable_holdings(
    page: &[Placement],
    holdings: &impl ArtefactHoldings,
    reading: &impl RepositoryReading,
    caller: &Caller,
) -> Result<Vec<Holding>, LineageLookupError> {
    let artefacts: BTreeSet<&str> = page
        .iter()
        .map(|placement| placement.artefact.as_str())
        .collect();
    let digests = artefacts
        .into_iter()
        .map(str::parse::<Digest>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(unavailable)?;
    let held = holdings.held(&digests).await.map_err(unavailable)?;
    let authorities: BTreeSet<uuid::Uuid> = held.iter().map(|holding| holding.authority).collect();
    let mut readable = BTreeSet::new();
    for authority in authorities {
        if reading
            .may_read(caller, authority)
            .await
            .map_err(unavailable)?
        {
            readable.insert(authority);
        }
    }
    Ok(held
        .into_iter()
        .filter(|holding| readable.contains(&holding.authority))
        .collect())
}
