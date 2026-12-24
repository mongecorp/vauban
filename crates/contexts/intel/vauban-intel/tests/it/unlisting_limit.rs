use vauban_intel::domain::{Listing, UnlistingLimit};

#[test]
fn lets_a_feed_stop_listing_up_to_its_share_of_the_advisories_it_listed() {
    assert!(UnlistingLimit::new(10).allows(100, 1_000));
}

#[test]
fn refuses_a_feed_that_stops_listing_more_than_its_share() {
    assert!(!UnlistingLimit::new(10).allows(101, 1_000));
}

#[test]
fn lets_a_small_feed_stop_listing_a_few_whatever_its_share() {
    assert!(UnlistingLimit::new(10).allows(10, 12));
}

#[test]
fn refuses_a_small_feed_that_stops_listing_more_than_a_few() {
    assert!(!UnlistingLimit::new(10).allows(11, 12));
}

#[test]
fn a_share_raised_lets_a_large_removal_through() {
    assert!(UnlistingLimit::new(100).allows(1_000, 1_000));
}

#[test]
fn defaults_to_a_tenth_of_what_the_feed_listed() {
    assert_eq!(UnlistingLimit::default(), UnlistingLimit::new(10));
}

#[test]
fn a_listing_names_the_ids_added_to_it_and_no_other() {
    let mut listing = Listing::default();
    listing.add("CGA-2222-3fqf-h4px");

    assert_eq!(
        ["CGA-2222-3fqf-h4px", "CGA-2222-46jc-4hmg"].map(|id| listing.names(id)),
        [true, false]
    );
}
