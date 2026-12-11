//! Storage's routes under `/api`: how the install is operated, for whoever administers it.

mod cache_signals;
mod outbound_destinations;
mod problem;

use utoipa::OpenApi;

pub use cache_signals::{CACHE_SIGNALS, CacheSignalsView, cache_signals_router};
pub use outbound_destinations::{
    OUTBOUND_DESTINATIONS, OutboundDestinationsView, OutboundSettingView,
    outbound_destinations_router,
};

#[derive(OpenApi)]
#[openapi(paths(cache_signals::read, outbound_destinations::read))]
struct StorageDocument;

/// Storage's routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    StorageDocument::openapi()
}
