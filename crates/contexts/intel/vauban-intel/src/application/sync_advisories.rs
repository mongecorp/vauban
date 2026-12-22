use time::OffsetDateTime;

use super::port::{AdvisorySets, AdvisorySetsError, FeedError, FeedListings, FeedSource};
use crate::domain::{Advisory, UnlistingLimit};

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

/// Brings every feed in `feeds` up to `source`'s vintage, as one advisory set.
pub async fn sync_advisories(
    sets: &impl AdvisorySets,
    listings: &impl FeedListings,
    source: &impl FeedSource,
    feeds: &[String],
    limit: UnlistingLimit,
    now: OffsetDateTime,
) -> Result<SyncReport, SyncError> {
    let set = sets.open().await?;
    let mut rejected = 0;
    let mut refused = Vec::new();
    for feed in feeds {
        let mut listing = Vec::new();
        let mut unreadable_in_feed = 0;
        let mut is_read_whole = true;
        for batch in source.records(feed)? {
            let mut advisories = Vec::new();
            for record in batch? {
                match Advisory::from_osv(&record) {
                    Ok(advisory) => advisories.push(advisory),
                    Err(_) => {
                        unreadable_in_feed += 1;
                        let listed = Advisory::listed_id(&record);
                        is_read_whole &= listed.is_some();
                        listing.extend(listed);
                    }
                }
            }
            sets.record(set, feed, &advisories).await?;
            listing.extend(advisories.into_iter().map(|advisory| advisory.id));
        }
        rejected += unreadable_in_feed;
        let is_read_whole = is_read_whole && !listing.is_empty();
        if is_read_whole {
            refused.extend(unlist(listings, set, feed, &listing, limit).await?);
        }
        sets.refreshed(feed, now).await?;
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
    listing: &[String],
    limit: UnlistingLimit,
) -> Result<Option<RefusedUnlisting>, SyncError> {
    let unlisted = listings.unlisted(feed, listing).await?;
    if unlisted == 0 {
        return Ok(None);
    }
    let listed = listings.listed(feed).await?;
    if !limit.allows(unlisted, listed) {
        tracing::warn!(
            feed,
            unlisted,
            listed,
            setting = "VAUBAN_ADVISORY_UNLISTED_PERCENT",
            "a feed no longer lists more advisories than the limit allows; none is dropped"
        );
        return Ok(Some(RefusedUnlisting {
            feed: feed.to_owned(),
            unlisted,
            listed,
        }));
    }
    listings.no_longer_listed(set, feed, listing).await?;
    Ok(None)
}
