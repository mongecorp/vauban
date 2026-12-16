use serde_json::json;

use super::{AUDIT, json_at, serving};

#[test]
fn the_home_offers_a_signed_out_visitor_neither_where_vauban_connects_nor_what_the_read_cache_did()
{
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("outboundDestinations"), None);
    assert_eq!(home["affordances"].get("cacheSignals"), None);
}

#[test]
fn the_home_names_no_outbound_destinations_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("outboundDestinations"), None);
}

#[test]
fn the_home_leads_to_the_frame_when_identity_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["frame"],
        json!({ "method": "GET", "href": "/api/frame" })
    );
}

#[test]
fn the_home_names_no_frame_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("frame"), None);
}

#[test]
fn the_home_leads_to_getting_started_when_identity_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["gettingStarted"],
        json!({ "method": "GET", "href": "/api/getting-started" })
    );
}

#[test]
fn the_home_names_no_getting_started_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("gettingStarted"), None);
}

#[test]
fn the_home_leads_to_the_overview_when_identity_is_served() {
    let serving = serving(Some(AUDIT));

    let home = json_at(&serving, "/api");

    assert_eq!(
        home["affordances"]["overview"],
        json!({ "method": "GET", "href": "/api/overview" })
    );
}

#[test]
fn the_home_names_no_overview_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("overview"), None);
}

#[test]
fn the_home_names_no_cache_signals_when_identity_is_not_served() {
    let serving = serving(None);

    let home = json_at(&serving, "/api");

    assert_eq!(home["affordances"].get("cacheSignals"), None);
}
