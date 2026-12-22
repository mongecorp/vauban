use proptest::collection::vec;
use proptest::prelude::*;
use vauban_intel::domain::PackageEcosystem;
use vauban_intel::domain::PackageEcosystem::{Alpine, Debian, Maven, Npm, RedHat};

fn version() -> impl Strategy<Value = String> {
    prop_oneof![
        "([0-9]:)?[0-9]{1,3}(\\.[0-9]{1,3}){0,3}([-~_+.]?(alpha|beta|rc|pre|p|sp|snapshot|ga|final|[a-z])[0-9]{0,2}){0,2}(-r?[0-9]{1,2})?",
        "[0-9a-z~^+._:-]{0,10}",
    ]
}

fn is_antisymmetric(ecosystem: PackageEcosystem, left: &str, right: &str) -> bool {
    ecosystem.compare_versions(left, right) == ecosystem.compare_versions(right, left).reverse()
}

fn is_totally_ordered_once_sorted(ecosystem: PackageEcosystem, mut versions: Vec<String>) -> bool {
    versions.sort_by(|left, right| ecosystem.compare_versions(left, right));
    versions.iter().enumerate().all(|(index, earlier)| {
        versions[index..]
            .iter()
            .all(|later| ecosystem.compare_versions(earlier, later).is_le())
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn alpine_ordering_is_antisymmetric(left in version(), right in version()) {
        prop_assert!(is_antisymmetric(Alpine, &left, &right));
    }

    #[test]
    fn debian_ordering_is_antisymmetric(left in version(), right in version()) {
        prop_assert!(is_antisymmetric(Debian, &left, &right));
    }

    #[test]
    fn maven_ordering_is_antisymmetric(left in version(), right in version()) {
        prop_assert!(is_antisymmetric(Maven, &left, &right));
    }

    #[test]
    fn npm_ordering_is_antisymmetric(left in version(), right in version()) {
        prop_assert!(is_antisymmetric(Npm, &left, &right));
    }

    #[test]
    fn red_hat_ordering_is_antisymmetric(left in version(), right in version()) {
        prop_assert!(is_antisymmetric(RedHat, &left, &right));
    }

    #[test]
    fn alpine_ordering_is_total(versions in vec(version(), 2..16)) {
        prop_assert!(is_totally_ordered_once_sorted(Alpine, versions));
    }

    #[test]
    fn debian_ordering_is_total(versions in vec(version(), 2..16)) {
        prop_assert!(is_totally_ordered_once_sorted(Debian, versions));
    }


    #[test]
    fn npm_ordering_is_total(versions in vec(version(), 2..16)) {
        prop_assert!(is_totally_ordered_once_sorted(Npm, versions));
    }

    #[test]
    fn red_hat_ordering_is_total(versions in vec(version(), 2..16)) {
        prop_assert!(is_totally_ordered_once_sorted(RedHat, versions));
    }
}

/// Every version a number and at most one qualifier spell, each qualifier after each separator,
/// with or without a digit: the shapes published versions take. A number after a hyphen alone
/// (`0-1`) is left out, as Maven orders it in a cycle with a zero release.
fn published_maven_versions() -> Vec<String> {
    let numbers = [
        "0", "1", "2", "10", "1.0", "1.1", "1.10", "2.0", "1.0.0", "1.0.1", "1.1.0", "1.0.0.0",
    ];
    let qualifiers = [
        "alpha",
        "beta",
        "milestone",
        "rc",
        "cr",
        "snapshot",
        "ga",
        "final",
        "release",
        "sp",
        "jre",
        "x",
        "a",
        "b",
        "m",
    ];
    let mut versions = Vec::new();
    for number in numbers {
        versions.push(number.to_owned());
        for separator in ["", "-", "."] {
            for qualifier in qualifiers {
                for digit in ["", "1", "2"] {
                    versions.push(format!("{number}{separator}{qualifier}{digit}"));
                }
            }
        }
    }
    versions
}

#[test]
fn maven_orders_every_number_with_at_most_one_qualifier_totally() {
    assert!(is_totally_ordered_once_sorted(
        Maven,
        published_maven_versions()
    ));
}
