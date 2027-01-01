//! The advisories kept, a page at a time, each with the holdings it reaches: across the install for
//! whoever administers it and across the repositories they may read for anyone else.

use std::collections::HashSet;

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_registry::contract::ReadableAuthorities;

use super::findings_register::{FindingsRegisterError, scope_of};
use super::port::{
    FeedsNoLongerSynced, FindingsAccess, KnownAdvisories, KnownAdvisory, KnownCursor, KnownFilter,
};
use crate::contract::CurrentAdvisorySet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownPage {
    /// The last advisory set committed.
    pub advisory_set: i64,
    /// When the oldest feed's advisories are from; none where no feed is synced.
    pub refreshed_at: Option<OffsetDateTime>,
    pub advisories: Vec<KnownAdvisory>,
    /// Each feed an advisory is kept from, whatever the filter.
    pub feeds: Vec<String>,
    pub feeds_no_longer_synced: HashSet<String>,
    /// Where the next page starts; none after the last.
    pub next: Option<KnownCursor>,
}

#[allow(clippy::too_many_arguments)]
pub async fn known_advisories(
    access: &impl FindingsAccess,
    authorities: &impl ReadableAuthorities,
    known: &impl KnownAdvisories,
    advisory_sets: &impl CurrentAdvisorySet,
    feeds: &impl FeedsNoLongerSynced,
    caller: &Caller,
    filter: &KnownFilter,
    after: Option<&KnownCursor>,
    limit: usize,
) -> Result<KnownPage, FindingsRegisterError> {
    let scope = scope_of(access, authorities, caller).await?;
    let mut advisories = known.page(&scope, filter, after, limit + 1).await?;
    let is_last = advisories.len() <= limit;
    advisories.truncate(limit);
    let next = advisories
        .last()
        .filter(|_| !is_last)
        .map(KnownCursor::from);
    Ok(KnownPage {
        advisory_set: advisory_sets.version().await?,
        refreshed_at: advisory_sets.refreshed_at().await?,
        advisories,
        feeds: known.feeds().await?,
        feeds_no_longer_synced: feeds.no_longer_synced().await?,
        next,
    })
}
