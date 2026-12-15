//! The findings register, a page at a time: each advisory with the released holdings it affects
//! and how many of those a waiver in force suppresses.

use time::OffsetDateTime;
use vauban_policy_contract::{HeldFinding, WaiversInForce, WaiversInForceUnavailable};
use vauban_registry::contract::{ArtefactHoldings, Holding, HoldingsError};
use vauban_storage::contract::Digest;

use vauban_identity_contract::Caller;

use super::port::{
    AffectedComponent, FeedsAccessError, FindingsAccess, FindingsRegister, FoundAdvisory,
    RegisterCursor,
};
use crate::contract::{AdvisorySetUnavailable, CurrentAdvisorySet, FindingsUnavailable};

#[derive(Debug, thiserror::Error)]
pub enum FindingsRegisterError {
    #[error("only an install administrator may read the findings register")]
    NotAdministrator,
    #[error(transparent)]
    Access(#[from] FeedsAccessError),
    #[error(transparent)]
    Findings(#[from] FindingsUnavailable),
    #[error(transparent)]
    Holdings(#[from] HoldingsError),
    #[error(transparent)]
    Waivers(#[from] WaiversInForceUnavailable),
    #[error(transparent)]
    AdvisorySet(#[from] AdvisorySetUnavailable),
}

/// One advisory of the register.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredAdvisory {
    pub found: FoundAdvisory,
    /// The holdings of an affected artefact in a repository declared immutable.
    pub released: u64,
    /// The released holdings in which a waiver in force suppresses every finding of it.
    pub waived: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterPage {
    /// The advisory set its findings were matched against.
    pub advisory_set: i64,
    /// When the least recently refreshed feed was last refreshed; none before the first sync.
    pub refreshed_at: Option<OffsetDateTime>,
    pub advisories: Vec<RegisteredAdvisory>,
    /// Where the next page starts; none after the last.
    pub next: Option<RegisterCursor>,
}

#[allow(clippy::too_many_arguments)]
pub async fn findings_register(
    access: &impl FindingsAccess,
    register: &impl FindingsRegister,
    holdings: &impl ArtefactHoldings,
    waivers: &impl WaiversInForce,
    advisory_sets: &impl CurrentAdvisorySet,
    caller: &Caller,
    after: Option<&RegisterCursor>,
    limit: usize,
    now: OffsetDateTime,
) -> Result<RegisterPage, FindingsRegisterError> {
    if !access.may_read(caller).await? {
        return Err(FindingsRegisterError::NotAdministrator);
    }
    let advisory_set = advisory_sets.version().await?;
    let refreshed_at = advisory_sets.refreshed_at().await?;
    let found = register.page(after, limit).await?;
    let next = (found.len() == limit)
        .then(|| found.last().map(RegisterCursor::from))
        .flatten();
    let mut advisories = Vec::with_capacity(found.len());
    for found in found {
        advisories.push(registered(register, holdings, waivers, found, now).await?);
    }
    Ok(RegisterPage {
        advisory_set,
        refreshed_at,
        advisories,
        next,
    })
}

async fn registered(
    register: &impl FindingsRegister,
    holdings: &impl ArtefactHoldings,
    waivers: &impl WaiversInForce,
    found: FoundAdvisory,
    now: OffsetDateTime,
) -> Result<RegisteredAdvisory, FindingsRegisterError> {
    let affected = register.affected(&found.feed, &found.advisory).await?;
    let released = released_holdings(holdings, &affected).await?;
    let held: Vec<HeldFinding> = released
        .iter()
        .flat_map(|holding| {
            affected
                .iter()
                .filter(|component| component.digest == holding.digest.to_string())
                .map(|component| HeldFinding {
                    digest: component.digest.clone(),
                    repository: holding.repository.clone(),
                    authority: holding.authority,
                    component: component.component.clone(),
                })
        })
        .collect();
    let covered = waivers.covering(&found.advisory, &held, now).await?;
    let waived = released
        .iter()
        .filter(|holding| is_wholly_waived(holding, &held, &covered))
        .count();
    Ok(RegisteredAdvisory {
        found,
        released: released.len() as u64,
        waived: waived as u64,
    })
}

async fn released_holdings(
    holdings: &impl ArtefactHoldings,
    affected: &[AffectedComponent],
) -> Result<Vec<Holding>, HoldingsError> {
    let mut digests: Vec<Digest> = affected
        .iter()
        .filter_map(|component| component.digest.parse().ok())
        .collect();
    digests.sort_by_key(ToString::to_string);
    digests.dedup();
    Ok(holdings
        .held(&digests)
        .await?
        .into_iter()
        .filter(|holding| holding.is_released)
        .collect())
}

/// Every finding of the advisory in the holding is suppressed.
fn is_wholly_waived(holding: &Holding, held: &[HeldFinding], covered: &[bool]) -> bool {
    let digest = holding.digest.to_string();
    held.iter()
        .zip(covered)
        .filter(|(finding, _)| finding.digest == digest && finding.repository == holding.repository)
        .all(|(_, is_covered)| *is_covered)
}
