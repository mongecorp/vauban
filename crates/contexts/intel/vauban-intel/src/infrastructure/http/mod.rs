//! Intel's routes under `/api`.

mod advisory_feeds;

pub use advisory_feeds::{
    ADVISORY_FEEDS, AdvisoryFeedView, AdvisoryFeedsApi, AdvisoryFeedsView, AdvisorySetView,
    advisory_feeds_router, openapi,
};
