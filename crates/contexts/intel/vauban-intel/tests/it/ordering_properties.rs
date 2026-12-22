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

/// Versions as Maven spells them: over any string, Maven's own order is not transitive.
fn maven_version() -> impl Strategy<Value = String> {
    "[0-9]{1,3}(\\.[0-9]{1,3}){0,3}([-.]?(alpha|beta|milestone|rc|cr|m|a|b|sp|snapshot|ga|final|release|jre|[a-z])[0-9]{0,2}){0,2}(-[0-9]{1,2})?"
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
    fn maven_ordering_is_total(versions in vec(maven_version(), 2..16)) {
        prop_assert!(is_totally_ordered_once_sorted(Maven, versions));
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
