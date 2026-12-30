use vauban_intel::domain::{AdvisoryRange, Candidate, UpperBound};

fn range(ecosystem: &str, package: &str, introduced: &str, upper: UpperBound) -> AdvisoryRange {
    AdvisoryRange {
        ecosystem: ecosystem.to_owned(),
        package: package.to_owned(),
        introduced: introduced.to_owned(),
        upper,
    }
}

fn fixed(version: &str) -> UpperBound {
    UpperBound::Fixed(version.to_owned())
}

fn candidate(
    purl_type: &str,
    namespace: Option<&str>,
    name: &str,
    version: &str,
    distro: Option<&str>,
) -> Candidate {
    Candidate {
        purl_type: purl_type.to_owned(),
        namespace: namespace.map(str::to_owned),
        name: name.to_owned(),
        version: version.to_owned(),
        distro: distro.map(str::to_owned),
        source: None,
    }
}

/// A binary package composition says was built from `source`.
fn built_from(source: &str, candidate: Candidate) -> Candidate {
    Candidate {
        source: Some(source.to_owned()),
        ..candidate
    }
}

fn openssl(version: &str, distro: &str) -> Candidate {
    candidate("deb", Some("debian"), "openssl", version, Some(distro))
}

#[test]
fn affects_a_debian_package_of_the_release_the_advisory_names() {
    let range = range("Debian:12", "openssl", "0", fixed("3.0.11-1~deb12u1"));
    assert!(range.affects(&openssl("3.0.9-1", "debian-12")));
}

#[test]
fn spares_the_same_package_of_another_release() {
    let range = range("Debian:12", "openssl", "0", fixed("3.0.11-1~deb12u1"));
    assert!(!range.affects(&openssl("3.0.9-1", "debian-13")));
}

#[test]
fn spares_a_package_at_the_fixed_version() {
    let range = range("Debian:12", "openssl", "0", fixed("3.0.11-1~deb12u1"));
    assert!(!range.affects(&openssl("3.0.11-1~deb12u1", "debian-12")));
}

#[test]
fn compares_debian_versions_with_their_epoch() {
    let range = range("Debian:12", "openssl", "0", fixed("1:1.0"));
    assert!(!range.affects(&openssl("2:0.9", "debian-12")));
}

#[test]
fn affects_the_last_affected_version_itself() {
    let range = range(
        "Alpine:v3.19",
        "busybox",
        "0",
        UpperBound::LastAffected("1.36.1-r15".to_owned()),
    );
    let busybox = candidate(
        "apk",
        Some("alpine"),
        "busybox",
        "1.36.1-r15",
        Some("alpine-3.19.1"),
    );
    assert!(range.affects(&busybox));
}

#[test]
fn spares_a_version_after_the_last_affected_one() {
    let range = range(
        "Alpine:v3.19",
        "busybox",
        "0",
        UpperBound::LastAffected("1.36.1-r15".to_owned()),
    );
    let busybox = candidate(
        "apk",
        Some("alpine"),
        "busybox",
        "1.36.1-r16",
        Some("alpine-3.19.1"),
    );
    assert!(!range.affects(&busybox));
}

#[test]
fn reads_an_alpine_release_from_its_major_and_minor_version() {
    let range = range("Alpine:v3.19", "busybox", "0", UpperBound::Open);
    let busybox = candidate(
        "apk",
        Some("alpine"),
        "busybox",
        "1.36.1-r15",
        Some("alpine-3.20.0"),
    );
    assert!(!range.affects(&busybox));
}

#[test]
fn affects_an_npm_package_by_semver_precedence() {
    let range = range("npm", "left-pad", "1.2.0", fixed("1.10.0"));
    assert!(range.affects(&candidate("npm", None, "left-pad", "1.9.0", None)));
}

#[test]
fn affects_a_crate_by_semver_precedence() {
    let range = range("crates.io", "tokio", "0.0.0-0", fixed("1.10.0"));
    assert!(range.affects(&candidate("cargo", None, "tokio", "1.9.0", None)));
}

#[test]
fn spares_a_crate_at_the_fixed_version() {
    let range = range("crates.io", "tokio", "0.0.0-0", fixed("1.10.0"));
    assert!(!range.affects(&candidate("cargo", None, "tokio", "1.10.0", None)));
}

#[test]
fn reads_a_crate_s_bound_of_two_parts_with_its_patch_at_zero() {
    let range = range("crates.io", "tokio", "0", fixed("1.10"));
    assert!(!range.affects(&candidate("cargo", None, "tokio", "1.10.0", None)));
}

#[test]
fn names_a_scoped_npm_package_with_its_scope() {
    let range = range("npm", "@angular/core", "0", fixed("17.0.0"));
    assert!(range.affects(&candidate("npm", Some("@angular"), "core", "16.2.0", None)));
}

#[test]
fn names_a_maven_artefact_by_group_and_artifact() {
    let range = range(
        "Maven",
        "org.apache.logging.log4j:log4j-core",
        "2.0",
        fixed("2.15.0"),
    );
    let log4j = candidate(
        "maven",
        Some("org.apache.logging.log4j"),
        "log4j-core",
        "2.14.1",
        None,
    );
    assert!(range.affects(&log4j));
}

#[test]
fn affects_a_snapshot_of_the_release_whose_fix_it_comes_before() {
    let range = range("Maven", "com.acme:app", "0", fixed("1.0"));
    let snapshot = candidate("maven", Some("com.acme"), "app", "1.0-SNAPSHOT", None);
    assert!(range.affects(&snapshot));
}

#[test]
fn spares_a_package_of_another_ecosystem_with_the_same_name() {
    let range = range("npm", "openssl", "0", UpperBound::Open);
    assert!(!range.affects(&openssl("3.0.9-1", "debian-12")));
}

#[test]
fn spares_a_package_of_an_ecosystem_no_comparator_orders() {
    let range = range("PyPI", "requests", "0", UpperBound::Open);
    assert!(!range.affects(&candidate("pypi", None, "requests", "2.0.0", None)));
}

#[test]
fn affects_the_introduced_version_itself() {
    let range = range("npm", "left-pad", "1.2.0", fixed("1.4.7"));
    assert!(range.affects(&candidate("npm", None, "left-pad", "1.2.0", None)));
}

#[test]
fn spares_a_version_before_the_introduced_one() {
    let range = range("npm", "left-pad", "1.2.0", fixed("1.4.7"));
    assert!(!range.affects(&candidate("npm", None, "left-pad", "1.1.9", None)));
}

#[test]
fn a_range_never_fixed_affects_every_later_version() {
    let range = range("npm", "left-pad", "1.2.0", UpperBound::Open);
    assert!(range.affects(&candidate("npm", None, "left-pad", "99.0.0", None)));
}

#[test]
fn affects_a_component_whose_version_cannot_be_ordered() {
    let range = range("npm", "left-pad", "1.2.0", fixed("1.4.7"));
    assert!(range.affects(&candidate("npm", None, "left-pad", "latest", None)));
}

#[test]
fn says_a_version_that_cannot_be_ordered_was_not_compared() {
    let range = range("npm", "left-pad", "1.2.0", fixed("1.4.7"));
    assert!(!range.compares(&candidate("npm", None, "left-pad", "latest", None)));
}

#[test]
fn spares_a_component_of_another_package_whose_version_cannot_be_ordered() {
    let range = range("npm", "left-pad", "1.2.0", fixed("1.4.7"));
    assert!(!range.affects(&candidate("npm", None, "right-pad", "latest", None)));
}

#[test]
fn a_range_whose_bound_cannot_be_ordered_affects_every_version_of_its_package() {
    let range = range("npm", "left-pad", "1.2.0", fixed("1.4.x"));
    assert!(range.affects(&candidate("npm", None, "left-pad", "9.0.0", None)));
}

#[test]
fn says_a_version_was_not_compared_with_a_bound_that_cannot_be_ordered() {
    let range = range("npm", "left-pad", "1.2.x", fixed("1.4.7"));
    assert!(!range.compares(&candidate("npm", None, "left-pad", "1.3.0", None)));
}

#[test]
fn compares_a_version_its_ecosystem_orders_with_bounds_it_orders() {
    let range = range(
        "npm",
        "left-pad",
        "0",
        UpperBound::LastAffected("1.4.7".to_owned()),
    );
    assert!(range.compares(&candidate("npm", None, "left-pad", "1.3.0", None)));
}

#[test]
fn spares_a_version_the_one_bound_that_can_be_ordered_excludes() {
    let range = range("npm", "left-pad", "2.0.0", fixed("2.4.x"));
    assert!(!range.affects(&candidate("npm", None, "left-pad", "1.0.0", None)));
}

#[test]
fn affects_a_version_too_long_to_order() {
    let range = range("npm", "left-pad", "1.2.0", fixed("1.4.7"));
    let too_long = "1".repeat(300);
    assert!(range.affects(&candidate("npm", None, "left-pad", &too_long, None)));
}

#[test]
fn says_a_version_too_long_to_order_was_not_compared() {
    let range = range("npm", "left-pad", "1.2.0", fixed("1.4.7"));
    let too_long = "1".repeat(300);
    assert!(!range.compares(&candidate("npm", None, "left-pad", &too_long, None)));
}

#[test]
fn reads_an_npm_bound_of_two_parts_with_its_patch_at_zero() {
    let range = range("npm", "left-pad", "0", fixed("1.2"));
    assert!(range.compares(&candidate("npm", None, "left-pad", "1.1.9", None)));
}

#[test]
fn spares_an_npm_version_at_a_fix_of_one_part() {
    let range = range("npm", "left-pad", "0", fixed("8"));
    assert!(!range.affects(&candidate("npm", None, "left-pad", "8.0.0", None)));
}

#[test]
fn cannot_order_an_npm_bound_with_a_leading_zero() {
    let range = range("npm", "left-pad", "0", fixed("2026.05.1"));
    assert!(!range.compares(&candidate("npm", None, "left-pad", "2026.4.0", None)));
}

fn key_of(candidate: &Candidate) -> Option<(String, String)> {
    candidate.advisory_key()
}

fn key(ecosystem: &str, package: &str) -> Option<(String, String)> {
    Some((ecosystem.to_owned(), package.to_owned()))
}

#[test]
fn files_a_debian_package_under_its_release() {
    assert_eq!(
        key_of(&openssl("3.0.9-1", "debian-12")),
        key("Debian:12", "openssl")
    );
}

#[test]
fn files_an_alpine_package_under_its_major_and_minor_release() {
    let busybox = candidate(
        "apk",
        Some("alpine"),
        "busybox",
        "1.36.1-r15",
        Some("alpine-3.19.1"),
    );
    assert_eq!(key_of(&busybox), key("Alpine:v3.19", "busybox"));
}

#[test]
fn files_a_scoped_npm_package_under_its_scoped_name() {
    let core = candidate("npm", Some("@angular"), "core", "16.2.0", None);
    assert_eq!(key_of(&core), key("npm", "@angular/core"));
}

#[test]
fn files_a_maven_artefact_under_group_and_artifact() {
    let log4j = candidate(
        "maven",
        Some("org.apache.logging.log4j"),
        "log4j-core",
        "2.14.1",
        None,
    );
    assert_eq!(
        key_of(&log4j),
        key("Maven", "org.apache.logging.log4j:log4j-core")
    );
}

#[test]
fn files_nothing_for_a_distribution_package_of_no_known_release() {
    let unknown = candidate("deb", Some("debian"), "openssl", "3.0.9-1", None);
    assert_eq!(key_of(&unknown), None);
}

#[test]
fn files_nothing_for_an_ecosystem_no_comparator_orders() {
    assert_eq!(
        key_of(&candidate("pypi", None, "requests", "2.0.0", None)),
        None
    );
}

#[test]
fn a_range_filed_under_a_components_key_judges_it_by_version_alone() {
    let log4j = candidate(
        "maven",
        Some("org.apache.logging.log4j"),
        "log4j-core",
        "2.14.1",
        None,
    );
    let (ecosystem, package) = log4j.advisory_key().expect("a Maven artefact has a key");
    assert!(range(&ecosystem, &package, "2.0", fixed("2.15.0")).affects(&log4j));
}

#[test]
fn orders_an_npm_prerelease_before_its_release() {
    let range = range("npm", "left-pad", "0", fixed("1.0.0"));
    assert!(range.affects(&candidate("npm", None, "left-pad", "1.0.0-alpha", None)));
}

#[test]
fn judges_a_debian_binary_by_the_advisories_of_its_source_package() {
    let range = range("Debian:12", "openssl", "0", fixed("3.0.11-1~deb12u1"));
    let libssl = candidate(
        "deb",
        Some("debian"),
        "libssl3",
        "3.0.9-1",
        Some("debian-12"),
    );
    assert!(range.affects(&built_from("openssl", libssl)));
}

#[test]
fn judges_an_alpine_binary_by_the_advisories_of_its_source_package() {
    let range = range("Alpine:v3.19", "openssl", "0", fixed("3.1.4-r5"));
    let libcrypto = candidate(
        "apk",
        Some("alpine"),
        "libcrypto3",
        "3.1.4-r1",
        Some("alpine-3.19.1"),
    );
    assert!(range.affects(&built_from("openssl", libcrypto)));
}

#[test]
fn files_a_binary_with_no_known_source_under_its_own_name() {
    let libssl = candidate(
        "deb",
        Some("debian"),
        "libssl3",
        "3.0.9-1",
        Some("debian-12"),
    );
    assert_eq!(
        libssl.advisory_key(),
        Some(("Debian:12".to_owned(), "libssl3".to_owned()))
    );
}
