use serde_json::json;

use super::{AUDIT, json_at, serving};

#[test]
fn the_home_leads_to_what_an_administrator_settles_when_identity_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["invitations"],
        json!({ "method": "GET", "href": "/api/invitations" })
    );
    assert_eq!(
        home["affordances"]["principals"],
        json!({ "method": "GET", "href": "/api/principals" })
    );
    assert_eq!(
        home["affordances"]["secondFactorPolicy"],
        json!({ "method": "GET", "href": "/api/second-factor-policy" })
    );
    assert_eq!(
        home["affordances"]["serviceAccounts"],
        json!({ "method": "GET", "href": "/api/service-accounts" })
    );
    assert_eq!(
        home["affordances"]["signUpRequests"],
        json!({ "method": "GET", "href": "/api/sign-up-requests" })
    );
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
fn the_home_leads_to_the_audit_record_when_it_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["audit"],
        json!({ "method": "GET", "href": "/api/audit" })
    );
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
