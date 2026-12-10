use vauban_api::{Affordance, AffordanceTemplate, HomeAffordances};
use vauban_intel::infrastructure::http as intel_http;

pub(super) fn offer(home: &mut HomeAffordances) {
    home.advisory_feeds = Some(Affordance::get(intel_http::ADVISORY_FEEDS));
    home.affected = Some(AffordanceTemplate::get(intel_http::AFFECTED));
}
