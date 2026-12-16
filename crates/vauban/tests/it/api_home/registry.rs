use super::{AUDIT, json_at, serving};

#[test]
fn the_home_offers_a_signed_out_visitor_no_repositories() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("repositories"), None);
}

#[test]
fn the_home_names_no_repositories_when_the_registry_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("repositories"), None);
}

#[test]
fn the_home_offers_a_signed_out_visitor_no_artefact_template() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("artefact"), None);
}

#[test]
fn the_home_offers_a_signed_out_visitor_no_artefacts() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("artefacts"), None);
}
