use vauban_api::{Affordance, HomeAffordances};
use vauban_identity::infrastructure::http as session;

pub(super) fn offer_to_visitors(home: &mut HomeAffordances) {
    home.invitation_acceptances = Some(Affordance::post(session::INVITATION_ACCEPTANCES));
    home.password_reset_lookups = Some(Affordance::post(session::PASSWORD_RESET_LOOKUPS));
    home.password_reset_uses = Some(Affordance::post(session::PASSWORD_RESET_USES));
}

pub(super) fn offer_to_administrators(home: &mut HomeAffordances) {
    home.audit = Some(Affordance::get(session::AUDIT));
    home.invitations = Some(Affordance::get(session::INVITATIONS));
    home.password_resets = Some(Affordance::get(session::PASSWORD_RESETS));
    home.principals = Some(Affordance::get(session::PRINCIPALS));
    home.second_factor_policy = Some(Affordance::get(session::SECOND_FACTOR_POLICY));
    home.service_accounts = Some(Affordance::get(session::SERVICE_ACCOUNTS));
    home.sign_up_requests = Some(Affordance::get(session::SIGN_UP_REQUESTS));
}
