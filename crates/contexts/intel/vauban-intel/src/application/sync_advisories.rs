use time::OffsetDateTime;

use super::port::{AdvisorySets, AdvisorySetsError, FeedError, FeedListings, FeedSource};
use crate::domain::{Advisory, Listing, UnlistingLimit};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub advisory_set: i64,
    /// Records that were not OSV, and so were not kept.
    pub rejected: usize,
    /// The feeds the limit kept from finding more advisories no longer listed than it allows.
    pub refused: Vec<RefusedUnlisting>,
}

/// A complete sync of `feed` that found more of its advisories no longer listed than the limit
/// allows, so none was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedUnlisting {
    pub feed: String,
    pub unlisted: u64,
    pub listed: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error(transparent)]
    Feed(#[from] FeedError),
    #[error(transparent)]
    AdvisorySets(#[from] AdvisorySetsError),
}

/// When the advisories a sync reads are from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dating {
    /// The sync itself, which has just downloaded them.
    Downloaded,
    /// The newest advisory among every feed synced, from a bundle an operator carried in whole.
    Carried,
}

/// Brings every feed in `feeds` up to `source`'s vintage, as one advisory set.
pub async fn sync_advisories(
    sets: &impl AdvisorySets,
    listings: &impl FeedListings,
    source: &impl FeedSource,
    feeds: &[String],
    limit: UnlistingLimit,
    dating: Dating,
    now: OffsetDateTime,
) -> Result<SyncReport, SyncError> {
    let set = sets.open().await?;
    let mut rejected = 0;
    let mut refused = Vec::new();
    let mut newest = None;
    for feed in feeds {
        let mut listing = Listing::default();
        let mut unreadable_in_feed = 0;
        let mut is_read_whole = true;
        for batch in source.records(feed)? {
            let mut advisories = Vec::new();
            for record in batch? {
                match Advisory::from_osv(&record) {
                    Ok(advisory) => advisories.push(advisory),
                    Err(_) => {
                        unreadable_in_feed += 1;
                        match Advisory::listed_id(&record) {
                            Some(id) => listing.add(&id),
                            None => is_read_whole = false,
                        }
                    }
                }
            }
            sets.record(set, feed, &advisories).await?;
            for advisory in &advisories {
                listing.add(&advisory.id);
                newest = newest.max(Some(advisory.modified).filter(|modified| *modified <= now));
            }
        }
        rejected += unreadable_in_feed;
        let is_read_whole = is_read_whole && !listing.is_empty();
        if is_read_whole {
            refused.extend(unlist(listings, set, feed, &listing, limit).await?);
        }
        if dating == Dating::Downloaded {
            sets.refreshed(feed, now).await?;
        }
    }
    if dating == Dating::Carried
        && let Some(newest) = newest
    {
        for feed in feeds {
            sets.refreshed(feed, newest).await?;
        }
    }
    Ok(SyncReport {
        advisory_set: sets.commit(set).await?,
        rejected,
        refused,
    })
}

/// Records in `set` the advisories `feed` no longer lists, unless there are more than `limit`
/// allows: then none is, and the refusal is answered.
async fn unlist(
    listings: &impl FeedListings,
    set: i64,
    feed: &str,
    listing: &Listing,
    limit: UnlistingLimit,
) -> Result<Option<RefusedUnlisting>, SyncError> {
    let unlisted = listings.unlisted(feed, listing).await?;
    if unlisted.is_empty() {
        return Ok(None);
    }
    let count = unlisted.len() as u64;
    let listed = listings.listed(feed).await?;
    if !limit.allows(count, listed) {
        tracing::warn!(
            feed,
            unlisted = count,
            listed,
            setting = "VAUBAN_ADVISORY_UNLISTED_PERCENT",
            "a feed no longer lists more advisories than the limit allows; none is dropped"
        );
        return Ok(Some(RefusedUnlisting {
            feed: feed.to_owned(),
            unlisted: count,
            listed,
        }));
    }
    listings.no_longer_listed(set, feed, &unlisted).await?;
    Ok(None)
}
