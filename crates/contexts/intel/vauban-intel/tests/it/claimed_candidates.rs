//! A purl an SBOM claims, read as the candidate matching would make of a component with it.

use vauban_intel::domain::Candidate;

fn candidate(purl_type: &str, namespace: Option<&str>, name: &str, version: &str) -> Candidate {
    Candidate {
        purl_type: purl_type.to_owned(),
        namespace: namespace.map(str::to_owned),
        name: name.to_owned(),
        version: version.to_owned(),
        distro: None,
        source: None,
    }
}

#[test]
fn a_claimed_npm_purl_reads_as_its_package_and_version() {
    assert_eq!(
        Candidate::claimed("pkg:npm/left-pad@1.3.0"),
        Some(candidate("npm", None, "left-pad", "1.3.0"))
    );
}

#[test]
fn a_claimed_scope_reads_decoded_as_the_namespace() {
    assert_eq!(
        Candidate::claimed("pkg:npm/%40angular/core@17.0.0"),
        Some(candidate("npm", Some("@angular"), "core", "17.0.0"))
    );
}

#[test]
fn a_claimed_name_percent_encoded_outside_ascii_reads_decoded() {
    assert_eq!(
        Candidate::claimed("pkg:npm/caf%C3%A9@1.0.0"),
        Some(candidate("npm", None, "café", "1.0.0"))
    );
}

#[test]
fn a_claimed_maven_purl_reads_its_group_as_the_namespace() {
    assert_eq!(
        Candidate::claimed("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"),
        Some(candidate(
            "maven",
            Some("org.apache.logging.log4j"),
            "log4j-core",
            "2.14.1"
        ))
    );
}

#[test]
fn a_claimed_debian_purl_reads_its_release_and_the_source_it_was_built_from() {
    assert_eq!(
        Candidate::claimed(
            "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&upstream=openssl&distro=debian-12"
        ),
        Some(Candidate {
            distro: Some("debian-12".to_owned()),
            source: Some("openssl".to_owned()),
            ..candidate("deb", Some("debian"), "libssl3", "3.0.11-1~deb12u2")
        })
    );
}

#[test]
fn a_claimed_source_with_its_own_version_reads_as_the_source_package_alone() {
    let claimed =
        Candidate::claimed("pkg:deb/debian/libc6@2.36-9?upstream=glibc%402.36&distro=debian-12");

    assert_eq!(
        claimed.and_then(|claimed| claimed.source),
        Some("glibc".to_owned())
    );
}

#[test]
fn a_claimed_version_with_an_epoch_reads_decoded() {
    assert_eq!(
        Candidate::claimed("pkg:deb/debian/perl@1%3A5.36.0-7?distro=debian-12")
            .map(|claimed| claimed.version),
        Some("1:5.36.0-7".to_owned())
    );
}

#[test]
fn a_claim_naming_no_version_reads_as_no_candidate() {
    assert_eq!(Candidate::claimed("pkg:npm/left-pad"), None);
}

#[test]
fn what_is_not_a_package_url_reads_as_no_candidate() {
    assert_eq!(Candidate::claimed("left-pad@1.3.0"), None);
}

#[test]
fn a_claimed_alpine_release_stated_without_its_family_reads_as_alpine_s() {
    let claimed = Candidate::claimed("pkg:apk/alpine/busybox@1.36.1-r15?arch=x86_64&distro=3.19.1");

    assert_eq!(
        claimed.and_then(|claimed| claimed.advisory_key()),
        Some(("Alpine:v3.19".to_owned(), "busybox".to_owned()))
    );
}

#[test]
fn a_claimed_debian_point_release_reads_as_its_major_release() {
    let claimed = Candidate::claimed("pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12.4");

    assert_eq!(
        claimed.and_then(|claimed| claimed.advisory_key()),
        Some(("Debian:12".to_owned(), "openssl".to_owned()))
    );
}

#[test]
fn a_claimed_epoch_stated_as_a_qualifier_reads_before_the_version() {
    assert_eq!(
        Candidate::claimed("pkg:deb/debian/perl@5.36.0-7?epoch=1&distro=debian-12")
            .map(|claimed| claimed.version),
        Some("1:5.36.0-7".to_owned())
    );
}

#[test]
fn a_claimed_version_carrying_its_epoch_takes_no_second_one() {
    assert_eq!(
        Candidate::claimed("pkg:deb/debian/perl@1%3A5.36.0-7?epoch=1&distro=debian-12")
            .map(|claimed| claimed.version),
        Some("1:5.36.0-7".to_owned())
    );
}

#[test]
fn a_claimed_ubuntu_package_is_keyed_under_no_debian_release() {
    let claimed = Candidate::claimed(
        "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?upstream=openssl&distro=ubuntu-22.04",
    );

    assert_eq!(claimed.and_then(|claimed| claimed.advisory_key()), None);
}

#[test]
fn a_claimed_wolfi_package_is_keyed_under_no_alpine_release() {
    let claimed =
        Candidate::claimed("pkg:apk/wolfi/openssl@3.1.0-r0?upstream=openssl&distro=wolfi-20230201");

    assert_eq!(claimed.and_then(|claimed| claimed.advisory_key()), None);
}

#[test]
fn a_claimed_debian_release_named_by_its_codename_is_keyed_under_none() {
    let claimed = Candidate::claimed("pkg:deb/debian/openssl@3.1.4-2?distro=debian-sid");

    assert_eq!(claimed.and_then(|claimed| claimed.advisory_key()), None);
}
