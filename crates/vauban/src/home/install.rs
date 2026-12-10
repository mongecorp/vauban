use vauban_api::{Affordance, HomeAffordances};

pub(super) fn offer(home: &mut HomeAffordances) {
    home.cache_signals = Some(Affordance::get(vauban_api::CACHE_SIGNALS));
    home.frame = Some(Affordance::get(vauban_api::FRAME));
    home.getting_started = Some(Affordance::get(vauban_api::GETTING_STARTED));
    home.outbound_destinations = Some(Affordance::get(vauban_api::OUTBOUND_DESTINATIONS));
    home.overview = Some(Affordance::get(vauban_api::OVERVIEW));
}
