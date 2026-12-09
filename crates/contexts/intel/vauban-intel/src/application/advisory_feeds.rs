use time::OffsetDateTime;
use vauban_identity_contract::Caller;

use super::port::{AdvisorySets, AdvisorySetsError, FeedRefresh, FeedsAccess, FeedsAccessError};

/// Which feeds the install syncs, how fresh each is, and the advisory set verdicts stand on.
#[derive(Debug, PartialEq, Eq)]
pub struct AdvisoryFeeds {
    pub advisory_set: i64,
    pub committed_at: Option<OffsetDateTime>,
    pub feeds: Vec<FeedRefresh>,
}

#[derive(Debug, thiserror::Error)]
pub enum AdvisoryFeedsError {
    #[error("only an install administrator may read the feeds")]
    NotAdministrator,
    #[error(transparent)]
    Access(#[from] FeedsAccessError),
    #[error(transparent)]
    Sets(#[from] AdvisorySetsError),
}

/// The feeds and the current advisory set, for whoever may read them.
pub async fn read_advisory_feeds(
    sets: &impl AdvisorySets,
    access: &impl FeedsAccess,
    caller: &Caller,
) -> Result<AdvisoryFeeds, AdvisoryFeedsError> {
    if !access.may_read(caller).await? {
        return Err(AdvisoryFeedsError::NotAdministrator);
    }
    Ok(AdvisoryFeeds {
        advisory_set: sets.current().await?,
        committed_at: sets.current_committed_at().await?,
        feeds: sets.refreshes().await?,
    })
}
