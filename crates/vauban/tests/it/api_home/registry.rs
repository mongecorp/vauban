use serde_json::json;

use super::{AUDIT, json_at, serving};

#[test]
fn the_home_leads_to_the_repositories_when_the_registry_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["repositories"],
        json!({ "method": "GET", "href": "/api/repositories" })
    );
}

#[test]
fn the_home_names_no_repositories_when_the_registry_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("repositories"), None);
}

#[test]
fn the_home_offers_the_template_an_artefact_s_address_is_expanded_from() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["artefact"],
        json!({ "method": "GET", "href": "/api/artefacts/{digest}" })
    );
}

#[test]
fn the_home_leads_to_the_artefacts_when_the_registry_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["artefacts"],
        json!({ "method": "GET", "href": "/api/artefacts" })
    );
}
