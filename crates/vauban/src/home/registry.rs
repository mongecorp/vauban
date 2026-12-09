use vauban_api::{Affordance, HomeAffordances};
use vauban_registry::infrastructure::http::REPOSITORIES;

pub(super) fn offer(home: &mut HomeAffordances) {
    home.repositories = Some(Affordance::get(REPOSITORIES));
}
