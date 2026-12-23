use vauban_api::{AffordanceTemplate, HomeAffordances};
use vauban_provenance::infrastructure::http::REPOSITORY_TRUST_OF;

pub(super) fn offer(home: &mut HomeAffordances) {
    home.repository_trust = Some(AffordanceTemplate::get(REPOSITORY_TRUST_OF));
}
