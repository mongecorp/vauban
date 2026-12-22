use std::cmp::Ordering;

use vauban_intel::domain::PackageEcosystem;

fn disagreements(ecosystem: PackageEcosystem, vectors: &str) -> Vec<String> {
    vectors
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let (left, operator, right) = (parts.next()?, parts.next()?, parts.next()?);
            let expected = match operator {
                "<" => Ordering::Less,
                "=" => Ordering::Equal,
                ">" => Ordering::Greater,
                _ => return Some(format!("unreadable vector: {line}")),
            };
            let actual = ecosystem.compare_versions(left, right);
            let reversed = ecosystem.compare_versions(right, left);
            (actual != expected || reversed != expected.reverse())
                .then(|| format!("{line}  — got {actual:?}, reversed {reversed:?}"))
        })
        .collect()
}

#[test]
fn alpine_orders_versions_as_apk_does() {
    let vectors = include_str!("../version_vectors/alpine-versions.txt");
    assert_eq!(
        disagreements(PackageEcosystem::Alpine, vectors),
        Vec::<String>::new()
    );
}

#[test]
fn debian_orders_versions_as_dpkg_does() {
    let vectors = include_str!("../version_vectors/debian-versions.txt");
    assert_eq!(
        disagreements(PackageEcosystem::Debian, vectors),
        Vec::<String>::new()
    );
}

#[test]
fn maven_orders_versions_as_comparable_version_does() {
    let vectors = include_str!("../version_vectors/maven-versions.txt");
    assert_eq!(
        disagreements(PackageEcosystem::Maven, vectors),
        Vec::<String>::new()
    );
}

#[test]
fn npm_orders_versions_by_semver_precedence() {
    let vectors = include_str!("../version_vectors/semver-versions.txt");
    assert_eq!(
        disagreements(PackageEcosystem::Npm, vectors),
        Vec::<String>::new()
    );
}

#[test]
fn red_hat_orders_versions_as_rpm_does() {
    let vectors = include_str!("../version_vectors/redhat-versions.txt");
    assert_eq!(
        disagreements(PackageEcosystem::RedHat, vectors),
        Vec::<String>::new()
    );
}

#[test]
fn alpine_ranks_a_zero_component_below_a_non_zero_one() {
    assert_eq!(
        PackageEcosystem::Alpine.compare_versions("1.0", "1.1"),
        Ordering::Less
    );
}

#[test]
fn alpine_ranks_a_component_with_more_leading_zeros_lower() {
    assert_eq!(
        PackageEcosystem::Alpine.compare_versions("1.005", "1.05"),
        Ordering::Less
    );
}

#[test]
fn maven_reads_a_release_qualifier_inside_a_version_as_the_release() {
    assert_eq!(
        PackageEcosystem::Maven.compare_versions("1.ga.1", "1"),
        Ordering::Greater
    );
}

#[test]
fn maven_orders_strings_no_version_spells_in_a_cycle_as_comparable_version_does() {
    assert_eq!(
        [
            PackageEcosystem::Maven.compare_versions("", "0:0"),
            PackageEcosystem::Maven.compare_versions("0:0", "-0m0"),
            PackageEcosystem::Maven.compare_versions("-0m0", ""),
        ],
        [Ordering::Less, Ordering::Less, Ordering::Less]
    );
}

#[test]
fn maven_orders_a_release_word_before_another_qualifier_in_a_cycle_as_comparable_version_does() {
    assert_eq!(
        [
            PackageEcosystem::Maven.compare_versions("5", "5jre"),
            PackageEcosystem::Maven.compare_versions("5jre", "5ga-alpha"),
            PackageEcosystem::Maven.compare_versions("5ga-alpha", "5"),
        ],
        [Ordering::Less, Ordering::Less, Ordering::Less]
    );
}

#[test]
fn maven_orders_a_trailing_release_word_in_a_cycle_as_comparable_version_does() {
    assert_eq!(
        [
            PackageEcosystem::Maven.compare_versions("5.alpha-alpha", "5.alpha-ga"),
            PackageEcosystem::Maven.compare_versions("5.alpha-ga", "5.alpha.sp-1"),
            PackageEcosystem::Maven.compare_versions("5.alpha.sp-1", "5.alpha-alpha"),
        ],
        [Ordering::Less, Ordering::Less, Ordering::Less]
    );
}

#[test]
fn maven_orders_qualifiers_after_a_dot_and_a_hyphen_in_a_cycle_as_comparable_version_does() {
    assert_eq!(
        [
            PackageEcosystem::Maven.compare_versions("5.sp.alpha-1", "5alpha"),
            PackageEcosystem::Maven.compare_versions("5alpha", "5"),
            PackageEcosystem::Maven.compare_versions("5", "5.sp.alpha-1"),
        ],
        [Ordering::Less, Ordering::Less, Ordering::Less]
    );
}

#[test]
fn maven_orders_a_release_word_inside_a_qualifier_in_a_cycle_as_comparable_version_does() {
    assert_eq!(
        [
            PackageEcosystem::Maven.compare_versions("7", "7.alphaga-0"),
            PackageEcosystem::Maven.compare_versions("7.alphaga-0", "7alpha"),
            PackageEcosystem::Maven.compare_versions("7alpha", "7"),
        ],
        [Ordering::Less, Ordering::Less, Ordering::Less]
    );
}

#[test]
fn maven_orders_a_number_after_a_zero_release_in_a_cycle_as_comparable_version_does() {
    assert_eq!(
        [
            PackageEcosystem::Maven.compare_versions("0", "0-1"),
            PackageEcosystem::Maven.compare_versions("0-1", "0.alpha-0"),
            PackageEcosystem::Maven.compare_versions("0.alpha-0", "0"),
        ],
        [Ordering::Less, Ordering::Less, Ordering::Less]
    );
}

#[test]
fn maven_orders_a_version_too_long_to_order_without_exhausting_the_stack() {
    let nested = "1-".repeat(512 * 1024);
    assert_eq!(
        PackageEcosystem::Maven.compare_versions(&nested, "1"),
        Ordering::Greater
    );
}

#[test]
fn maven_orders_versions_too_long_to_order_by_their_first_characters() {
    let prefix = "1.".repeat(128);
    assert_eq!(
        PackageEcosystem::Maven.compare_versions(&format!("{prefix}1"), &format!("{prefix}2")),
        Ordering::Equal
    );
}

#[test]
fn maven_bounds_a_long_multibyte_version_by_its_characters() {
    let multibyte = "é".repeat(1024);
    assert_eq!(
        PackageEcosystem::Maven.compare_versions(&multibyte, &multibyte),
        Ordering::Equal
    );
}
