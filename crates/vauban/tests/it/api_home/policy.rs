use serde_json::json;

use super::{AUDIT, json_at, serving};

#[test]
fn the_home_leads_to_the_waiver_register_when_policy_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["waivers"],
        json!({ "method": "GET", "href": "/api/waivers" })
    );
}

#[test]
fn the_home_names_no_waiver_register_when_policy_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("waivers"), None);
}

#[test]
fn the_home_offers_the_template_a_denial_s_address_is_expanded_from() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["denial"],
        json!({ "method": "GET", "href": "/api/denials/{reference}" })
    );
}

#[test]
fn the_home_offers_the_template_a_verdict_is_read_by_reference_from() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["verdict"],
        json!({ "method": "GET", "href": "/api/verdict{?repository,reference}" })
    );
}

#[test]
fn the_home_offers_no_denial_template_when_policy_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("denial"), None);
}

#[test]
fn the_home_offers_previewing_a_draft_policy_when_policy_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["policyPreviews"],
        json!({ "method": "POST", "href": "/api/policy-previews" })
    );
}

#[test]
fn the_home_offers_no_draft_policy_preview_when_policy_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("policyPreviews"), None);
}

#[test]
fn the_home_leads_to_the_policy_in_force_when_policy_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["policy"],
        json!({ "method": "GET", "href": "/api/policy" })
    );
}

#[test]
fn the_home_names_no_policy_when_policy_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("policy"), None);
}

#[test]
fn the_home_offers_the_template_an_advisory_set_s_changes_are_read_from() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["advisorySet"],
        json!({ "method": "GET", "href": "/api/advisory-sets/{version}/changes" })
    );
}

#[test]
fn the_home_offers_no_advisory_set_template_when_policy_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("advisorySet"), None);
}
