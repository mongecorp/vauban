use vauban_api::{Affordance, AffordanceTemplate, HomeAffordances};
use vauban_registry::infrastructure::http::{ARTEFACT, ARTEFACTS, REPOSITORIES};

pub(super) fn offer(home: &mut HomeAffordances) {
    home.repositories = Some(Affordance::get(REPOSITORIES));
    home.artefacts = Some(Affordance::get(ARTEFACTS));
    home.artefact = Some(AffordanceTemplate::get(ARTEFACT));
}
