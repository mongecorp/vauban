//! The findings register, a page at a time: each advisory with the holdings it reaches, the
//! released among them, and how many of those a waiver in force suppresses, across the install for
//! whoever administers it and across the repositories they may read for anyone else.

use std::collections::HashSet;

use time::OffsetDateTime;
use vauban_policy_contract::{HeldFinding, WaiversInForce, WaiversInForceUnavailable};
use vauban_registry::contract::{
    ArtefactHoldings, Holding, HoldingsError, ReadableAuthorities, ReadableAuthoritiesUnavailable,
};
use vauban_storage::contract::Digest;

use vauban_identity_contract::Caller;

use super::port::{
    AffectedComponent, FeedsAccessError, FeedsNoLongerSynced, FindingsAccess, FindingsRegister,
    FoundAdvisory, RegisterCursor, RegisterFilter, RegisterScope, RegisterTotal,
};
use crate::contract::{AdvisorySetUnavailable, CurrentAdvisorySet, FindingsUnavailable};

#[derive(Debug, thiserror::Error)]
pub enum FindingsRegisterError {
    #[error(transparent)]
    Access(#[from] FeedsAccessError),
    #[error(transparent)]
    Readable(#[from] ReadableAuthoritiesUnavailable),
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
    /// The released holdings in which a waiver in force suppresses every finding of it.
    pub waived: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterPage {
    /// The advisory set its findings were matched against.
    pub advisory_set: i64,
    /// When the oldest feed's advisories are from; none where no feed is synced.
    pub refreshed_at: Option<OffsetDateTime>,
    pub advisories: Vec<RegisteredAdvisory>,
    pub feeds_no_longer_synced: HashSet<String>,
    /// Each severity a feed states of an advisory the caller may read of, whatever the filter.
    pub severities: Vec<String>,
    /// Where the next page starts; none after the last.
    pub next: Option<RegisterCursor>,
}

#[allow(clippy::too_many_arguments)]
pub async fn findings_register(
    access: &impl FindingsAccess,
    authorities: &impl ReadableAuthorities,
    register: &impl FindingsRegister,
    holdings: &impl ArtefactHoldings,
    waivers: &impl WaiversInForce,
    advisory_sets: &impl CurrentAdvisorySet,
    feeds: &impl FeedsNoLongerSynced,
    caller: &Caller,
    filter: &RegisterFilter,
    after: Option<&RegisterCursor>,
    limit: usize,
    now: OffsetDateTime,
) -> Result<RegisterPage, FindingsRegisterError> {
    let scope = scope_of(access, authorities, caller).await?;
    let advisory_set = advisory_sets.version().await?;
    let refreshed_at = advisory_sets.refreshed_at().await?;
    let (found, severities) = if reaches_nothing(&scope) {
        (Vec::new(), Vec::new())
    } else {
        tokio::try_join!(
            register.page(&scope, filter, after, limit),
            register.severities(&scope),
        )?
    };
    let next = (found.len() == limit)
        .then(|| found.last().map(RegisterCursor::from))
        .flatten();
    let mut advisories = Vec::with_capacity(found.len());
    for found in found {
        advisories.push(registered(register, holdings, waivers, &scope, found, now).await?);
    }
    Ok(RegisterPage {
        advisory_set,
        refreshed_at,
        advisories,
        feeds_no_longer_synced: feeds.no_longer_synced().await?,
        severities,
        next,
    })
}

/// What the register the caller may read counts across every page, through `filter`.
pub async fn register_total(
    access: &impl FindingsAccess,
    authorities: &impl ReadableAuthorities,
    register: &impl FindingsRegister,
    caller: &Caller,
    filter: &RegisterFilter,
) -> Result<RegisterTotal, FindingsRegisterError> {
    let scope = scope_of(access, authorities, caller).await?;
    if reaches_nothing(&scope) {
        return Ok(RegisterTotal::default());
    }
    Ok(register.total(&scope, filter).await?)
}

pub(super) async fn scope_of(
    access: &impl FindingsAccess,
    authorities: &impl ReadableAuthorities,
    caller: &Caller,
) -> Result<RegisterScope, FindingsRegisterError> {
    Ok(if access.may_read(caller).await? {
        RegisterScope::Install
    } else {
        RegisterScope::Authorities(authorities.readable(caller).await?)
    })
}

fn reaches_nothing(scope: &RegisterScope) -> bool {
    matches!(scope, RegisterScope::Authorities(readable) if readable.is_empty())
}

async fn registered(
    register: &impl FindingsRegister,
    holdings: &impl ArtefactHoldings,
    waivers: &impl WaiversInForce,
    scope: &RegisterScope,
    found: FoundAdvisory,
    now: OffsetDateTime,
) -> Result<RegisteredAdvisory, FindingsRegisterError> {
    let affected = register.affected(&found.feed, &found.advisory).await?;
    let released: Vec<Holding> = released_holdings(holdings, &affected)
        .await?
        .into_iter()
        .filter(|holding| is_in(scope, holding))
        .collect();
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
        waived: waived as u64,
    })
}

fn is_in(scope: &RegisterScope, holding: &Holding) -> bool {
    match scope {
        RegisterScope::Install => true,
        RegisterScope::Authorities(authorities) => authorities.contains(&holding.authority),
    }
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
