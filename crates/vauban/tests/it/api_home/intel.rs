use serde_json::json;

use super::{AUDIT, json_at, serving};

#[test]
fn the_home_leads_to_the_advisory_feeds_when_intel_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["advisoryFeeds"],
        json!({ "method": "GET", "href": "/api/advisory-feeds" })
    );
}

#[test]
fn the_home_names_no_advisory_feeds_when_intel_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("advisoryFeeds"), None);
}

#[test]
fn the_home_leads_to_the_findings_register_when_intel_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["findings"],
        json!({ "method": "GET", "href": "/api/findings" })
    );
}
