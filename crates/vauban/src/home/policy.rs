use vauban_api::{Affordance, AffordanceTemplate, HomeAffordances};
use vauban_policy::infrastructure::http as policy_http;

pub(super) fn offer_to_visitors(home: &mut HomeAffordances) {
    home.waivers = Some(Affordance::get(policy_http::WAIVERS));
    home.denial = Some(AffordanceTemplate::get(policy_http::DENIAL));
    home.advisory_set = Some(AffordanceTemplate::get(policy_http::ADVISORY_SET_CHANGES));
    home.verdict = Some(AffordanceTemplate::get(policy_http::VERDICT_BY_REFERENCE));
}

pub(super) fn offer(home: &mut HomeAffordances) {
    home.policy = Some(Affordance::get(policy_http::POLICY));
    home.policy_previews = Some(Affordance::post(policy_http::POLICY_PREVIEWS));
}
