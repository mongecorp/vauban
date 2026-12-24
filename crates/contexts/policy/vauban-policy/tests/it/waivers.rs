use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use vauban_intel::contract::Scoring;
use vauban_policy::domain::{
    Finding, InvalidWaiver, NamedAdvisory, Severity, Waiver, WaiverRequest, WaiverScope,
    named_whole,
};

const NOW: OffsetDateTime = datetime!(2026-12-06 12:00 UTC);
const DIGEST: &str = "sha256:aaaa";
const REPOSITORY: &str = "team/app";
const AUTHORITY: uuid::Uuid = uuid::Uuid::from_u128(42);
const OPENSSL: &str = "pkg:deb/debian/openssl@3.0.9-1?distro=debian-12";

fn request(scope: WaiverScope) -> WaiverRequest {
    WaiverRequest {
        advisory: "CVE-2026-1234".to_owned(),
        scope,
        authority: AUTHORITY,
        justification: "Not reachable: the service never parses certificates".to_owned(),
        expires_at: NOW + Duration::days(30),
    }
}

fn granted(scope: WaiverScope) -> Waiver {
    Waiver::grant(request(scope), NOW).expect("a justified waiver within the cap")
}

fn finding(advisory: &str, component: &str) -> Finding {
    Finding {
        advisory: advisory.to_owned(),
        component: component.to_owned(),
        path: "/var/lib/dpkg/status".to_owned(),
        severity: Severity::High,
        is_severity_stated: true,
        is_version_compared: true,
        scoring: Scoring::NotScoredYet,
        fixed_version: None,
    }
}

fn the_finding() -> WaiverScope {
    WaiverScope::Finding {
        artefact: DIGEST.to_owned(),
        component: OPENSSL.to_owned(),
    }
}

#[test]
fn refuses_a_waiver_without_a_justification() {
    let unjustified = WaiverRequest {
        justification: "   ".to_owned(),
        ..request(the_finding())
    };
    assert_eq!(
        Waiver::grant(unjustified, NOW),
        Err(InvalidWaiver::Unjustified)
    );
}

#[test]
fn refuses_a_waiver_that_outlasts_the_cap() {
    let too_long = WaiverRequest {
        expires_at: NOW + Waiver::LONGEST + Duration::seconds(1),
        ..request(the_finding())
    };
    assert_eq!(Waiver::grant(too_long, NOW), Err(InvalidWaiver::BeyondCap));
}

#[test]
fn refuses_a_waiver_that_has_already_expired() {
    let past = WaiverRequest {
        expires_at: NOW,
        ..request(the_finding())
    };
    assert_eq!(Waiver::grant(past, NOW), Err(InvalidWaiver::AlreadyExpired));
}

#[test]
fn a_finding_waiver_covers_that_finding() {
    let waiver = granted(the_finding());
    assert!(waiver.covers(
        DIGEST,
        REPOSITORY,
        AUTHORITY,
        &finding("CVE-2026-1234", OPENSSL),
        NOW
    ));
}

#[test]
fn a_finding_waiver_leaves_the_same_advisory_on_another_artefact() {
    let waiver = granted(the_finding());
    assert!(!waiver.covers(
        "sha256:bbbb",
        REPOSITORY,
        AUTHORITY,
        &finding("CVE-2026-1234", OPENSSL),
        NOW
    ));
}

#[test]
fn a_waiver_never_covers_another_advisory() {
    let waiver = granted(the_finding());
    assert!(!waiver.covers(
        DIGEST,
        REPOSITORY,
        AUTHORITY,
        &finding("CVE-2026-9999", OPENSSL),
        NOW
    ));
}

#[test]
fn an_artefact_waiver_covers_the_advisory_on_any_component_of_it() {
    let waiver = granted(WaiverScope::Artefact {
        artefact: DIGEST.to_owned(),
    });
    assert!(waiver.covers(
        DIGEST,
        REPOSITORY,
        AUTHORITY,
        &finding("CVE-2026-1234", "pkg:npm/x@1.0.0"),
        NOW
    ));
}

#[test]
fn a_repository_waiver_covers_the_advisory_on_any_artefact_of_it() {
    let waiver = granted(WaiverScope::Repository {
        repository: REPOSITORY.to_owned(),
    });
    assert!(waiver.covers(
        "sha256:bbbb",
        REPOSITORY,
        AUTHORITY,
        &finding("CVE-2026-1234", OPENSSL),
        NOW
    ));
}

#[test]
fn a_repository_waiver_leaves_another_repository() {
    let waiver = granted(WaiverScope::Repository {
        repository: REPOSITORY.to_owned(),
    });
    assert!(!waiver.covers(
        DIGEST,
        "team/other",
        AUTHORITY,
        &finding("CVE-2026-1234", OPENSSL),
        NOW
    ));
}

#[test]
fn a_component_waiver_covers_the_advisory_on_that_component_in_any_artefact() {
    let waiver = granted(WaiverScope::Component {
        component: OPENSSL.to_owned(),
    });
    assert!(waiver.covers(
        "sha256:bbbb",
        REPOSITORY,
        AUTHORITY,
        &finding("CVE-2026-1234", OPENSSL),
        NOW
    ));
}

#[test]
fn a_waiver_covers_nothing_judged_under_another_authority() {
    let waiver = granted(WaiverScope::Component {
        component: OPENSSL.to_owned(),
    });
    assert!(!waiver.covers(
        DIGEST,
        REPOSITORY,
        uuid::Uuid::from_u128(7),
        &finding("CVE-2026-1234", OPENSSL),
        NOW
    ));
}

#[test]
fn a_lapsed_waiver_covers_nothing() {
    let waiver = granted(the_finding());
    let after_expiry = NOW + Duration::days(30);
    assert!(!waiver.covers(
        DIGEST,
        REPOSITORY,
        AUTHORITY,
        &finding("CVE-2026-1234", OPENSSL),
        after_expiry
    ));
}

#[test]
fn a_waiver_may_last_exactly_the_cap() {
    let longest = WaiverRequest {
        expires_at: NOW + Waiver::LONGEST,
        ..request(the_finding())
    };
    assert!(Waiver::grant(longest, NOW).is_ok());
}

#[test]
fn a_waiver_named_by_an_alias_covers_the_finding_of_the_record_it_names() {
    let by_alias = granted(the_finding())
        .naming(vec!["GHSA-aaaa-bbbb-cccc".to_owned()])
        .expect("the alias names a record");

    assert!(by_alias.covers(
        DIGEST,
        REPOSITORY,
        AUTHORITY,
        &finding("GHSA-aaaa-bbbb-cccc", OPENSSL),
        NOW
    ));
}

#[test]
fn a_waiver_named_by_an_alias_covers_every_record_it_names() {
    let by_alias = granted(the_finding())
        .naming(vec![
            "GHSA-aaaa-bbbb-cccc".to_owned(),
            "DEBIAN-CVE-2026-1234".to_owned(),
        ])
        .expect("the alias names two records");

    assert!(by_alias.covers(
        DIGEST,
        REPOSITORY,
        AUTHORITY,
        &finding("DEBIAN-CVE-2026-1234", OPENSSL),
        NOW
    ));
}

#[test]
fn a_waiver_named_by_an_alias_never_covers_a_record_it_does_not_name() {
    let by_alias = granted(the_finding())
        .naming(vec!["GHSA-aaaa-bbbb-cccc".to_owned()])
        .expect("the alias names a record");

    assert!(!by_alias.covers(
        DIGEST,
        REPOSITORY,
        AUTHORITY,
        &finding("CVE-2026-1234", OPENSSL),
        NOW
    ));
}

#[test]
fn refuses_a_waiver_whose_advisory_names_no_known_record() {
    assert_eq!(
        granted(the_finding()).naming(Vec::new()),
        Err(InvalidWaiver::UnknownAdvisory)
    );
}

const SHARED: &str = "DSA-5800-1";

fn standing_for(record: &str, aliases: &[&str]) -> NamedAdvisory {
    NamedAdvisory {
        record: record.to_owned(),
        aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
    }
}

#[test]
fn refuses_a_waiver_named_by_one_cve_of_a_record_standing_for_several() {
    let records = [standing_for(SHARED, &["CVE-2026-5678", "CVE-2026-9999"])];

    assert_eq!(
        named_whole("CVE-2026-5678", &records),
        Err(InvalidWaiver::SharedRecord {
            advisory: "CVE-2026-5678".to_owned(),
            records: vec![SHARED.to_owned()],
            others: vec!["CVE-2026-9999".to_owned()],
        })
    );
}

#[test]
fn accepts_a_waiver_named_by_the_record_standing_for_several_cves() {
    let records = [standing_for(SHARED, &["CVE-2026-5678", "CVE-2026-9999"])];

    assert_eq!(named_whole(SHARED, &records), Ok(()));
}

#[test]
fn accepts_a_waiver_named_by_the_only_cve_of_a_record() {
    let records = [standing_for(
        "GHSA-2026-aaaa-bbbb",
        &["CVE-2026-1234", "PYSEC-2026-1"],
    )];

    assert_eq!(named_whole("CVE-2026-1234", &records), Ok(()));
}

#[test]
fn a_waiver_granted_before_still_covers_the_findings_of_a_record_standing_for_several_cves() {
    let kept = granted(the_finding())
        .naming(vec![SHARED.to_owned()])
        .expect("a kept waiver names its records");

    assert!(kept.covers(
        DIGEST,
        REPOSITORY,
        AUTHORITY,
        &finding(SHARED, OPENSSL),
        NOW
    ));
}

#[test]
fn accepts_a_waiver_named_by_another_id_of_a_record_standing_for_one_cve() {
    let records = [standing_for(
        "GHSA-2026-aaaa-bbbb",
        &["CVE-2026-1234", "PYSEC-2026-1"],
    )];

    assert_eq!(named_whole("PYSEC-2026-1", &records), Ok(()));
}
