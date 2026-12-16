use vauban_api::{Affordance, HomeAffordances};
use vauban_storage::infrastructure::http as storage_http;

pub(super) fn offer(home: &mut HomeAffordances) {
    home.frame = Some(Affordance::get(vauban_api::FRAME));
    home.getting_started = Some(Affordance::get(vauban_api::GETTING_STARTED));
    home.overview = Some(Affordance::get(vauban_api::OVERVIEW));
}

pub(super) fn offer_to_administrators(home: &mut HomeAffordances) {
    home.cache_signals = Some(Affordance::get(storage_http::CACHE_SIGNALS));
    home.outbound_destinations = Some(Affordance::get(storage_http::OUTBOUND_DESTINATIONS));
}
