use serde_json::json;

use super::{AUDIT, json_at, serving};

#[test]
fn the_home_offers_a_signed_out_visitor_nothing_to_administer() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    for administered in [
        "audit",
        "invitations",
        "passwordResets",
        "principals",
        "secondFactorPolicy",
        "serviceAccounts",
        "signUpRequests",
    ] {
        assert_eq!(
            home["affordances"].get(administered),
            None,
            "{administered}"
        );
    }
}

#[test]
fn the_home_names_nothing_to_administer_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    for administered in [
        "invitations",
        "principals",
        "secondFactorPolicy",
        "serviceAccounts",
        "signUpRequests",
    ] {
        assert_eq!(
            home["affordances"].get(administered),
            None,
            "{administered}"
        );
    }
}

#[test]
fn the_home_names_no_audit_record_when_it_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("audit"), None);
}

#[test]
fn the_home_leads_a_signed_out_visitor_to_accepting_an_invitation_when_identity_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["invitationAcceptances"],
        json!({ "method": "POST", "href": "/api/invitation-acceptances" })
    );
}

#[test]
fn the_home_names_no_invitation_acceptance_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("invitationAcceptances"), None);
}
