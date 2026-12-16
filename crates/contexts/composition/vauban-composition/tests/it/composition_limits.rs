//! The limits a composition names are read back by every release, even one that does not know them.

use vauban_composition::contract::{Limit, UnknownReason};

#[test]
fn a_limit_named_by_a_later_release_is_read_as_unrecognised() {
    let stored =
        r#"{ "reason": "limit_crossed", "layer": "sha256:abc", "limit": "a_later_limit" }"#;

    let reason: UnknownReason = serde_json::from_str(stored).expect("a stored reason is read");

    assert_eq!(
        reason,
        UnknownReason::LimitCrossed {
            layer: "sha256:abc".to_owned(),
            limit: Limit::Unrecognised,
        }
    );
}

#[test]
fn the_image_size_limit_is_named_for_people() {
    assert_eq!(
        Limit::InflatedBytesPerImage.to_string(),
        "inflated bytes per image"
    );
}
