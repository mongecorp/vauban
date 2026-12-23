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
