use vauban_api::{Affordance, AffordanceTemplate, HomeAffordances};
use vauban_policy::infrastructure::http as policy_http;

pub(super) fn offer(home: &mut HomeAffordances) {
    home.waivers = Some(Affordance::get(policy_http::WAIVERS));
    home.denial = Some(AffordanceTemplate::get(policy_http::DENIAL));
}
