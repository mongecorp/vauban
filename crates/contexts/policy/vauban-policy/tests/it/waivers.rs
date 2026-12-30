use time::macros::{date, datetime};
use time::{Duration, OffsetDateTime};
use vauban_intel::contract::Scoring;
use vauban_policy::domain::{
    Finding, InvalidWaiver, NamedAdvisory, Severity, Waiver, WaiverReach, WaiverRequest,
    WaiverScope, reach_of,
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
        is_informational: false,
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
fn a_waiver_s_latest_expiry_is_the_day_the_cap_falls_on() {
    assert_eq!(Waiver::latest_expiry(NOW), date!(2027 - 03 - 06));
}

#[test]
fn a_waiver_may_last_until_its_latest_expiry() {
    let until_the_latest_day = WaiverRequest {
        expires_at: Waiver::latest_expiry(NOW).midnight().assume_utc(),
        ..request(the_finding())
    };
    assert!(Waiver::grant(until_the_latest_day, NOW).is_ok());
}

#[test]
fn refuses_a_waiver_that_lasts_to_the_day_after_its_latest_expiry() {
    let a_day_too_long = WaiverRequest {
        expires_at: Waiver::latest_expiry(NOW).midnight().assume_utc() + Duration::days(1),
        ..request(the_finding())
    };
    assert_eq!(
        Waiver::grant(a_day_too_long, NOW),
        Err(InvalidWaiver::BeyondCap)
    );
}

#[test]
fn a_waiver_named_by_an_alias_covers_the_finding_of_the_record_it_names() {
    let by_alias = granted(the_finding()).naming(vec!["GHSA-aaaa-bbbb-cccc".to_owned()]);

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
    let by_alias = granted(the_finding()).naming(vec![
        "GHSA-aaaa-bbbb-cccc".to_owned(),
        "DEBIAN-CVE-2026-1234".to_owned(),
    ]);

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
    let by_alias = granted(the_finding()).naming(vec!["GHSA-aaaa-bbbb-cccc".to_owned()]);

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
        reach_of("CVE-2026-1234", &[]),
        Err(InvalidWaiver::UnknownAdvisory)
    );
}

const SHARED: &str = "DSA-5800-1";

fn standing_for(record: &str, aliases: &[&str]) -> NamedAdvisory {
    NamedAdvisory {
        record: record.to_owned(),
        aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
        upstream: Vec::new(),
    }
}

fn coming_from(record: &str, upstream: &[&str]) -> NamedAdvisory {
    NamedAdvisory {
        record: record.to_owned(),
        aliases: Vec::new(),
        upstream: upstream.iter().map(|id| (*id).to_owned()).collect(),
    }
}

fn covering(records: &[&str]) -> WaiverReach {
    WaiverReach {
        records: records.iter().map(|record| (*record).to_owned()).collect(),
        ..WaiverReach::default()
    }
}

fn covering_what_comes_from_it(records: &[&str]) -> WaiverReach {
    WaiverReach {
        coming_from_it: records.iter().map(|record| (*record).to_owned()).collect(),
        ..WaiverReach::default()
    }
}

#[test]
fn refuses_a_waiver_named_by_one_cve_of_a_record_standing_for_several() {
    let records = [standing_for(SHARED, &["CVE-2026-5678", "CVE-2026-9999"])];

    assert_eq!(
        reach_of("CVE-2026-5678", &records),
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

    assert_eq!(reach_of(SHARED, &records), Ok(covering(&[SHARED])));
}

#[test]
fn accepts_a_waiver_named_by_the_only_cve_of_a_record() {
    let records = [standing_for(
        "GHSA-2026-aaaa-bbbb",
        &["CVE-2026-1234", "PYSEC-2026-1"],
    )];

    assert_eq!(
        reach_of("CVE-2026-1234", &records),
        Ok(covering(&["GHSA-2026-aaaa-bbbb"]))
    );
}

#[test]
fn a_waiver_granted_before_still_covers_the_findings_of_a_record_standing_for_several_cves() {
    let kept = granted(the_finding()).naming(vec![SHARED.to_owned()]);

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

    assert_eq!(
        reach_of("PYSEC-2026-1", &records),
        Ok(covering(&["GHSA-2026-aaaa-bbbb"]))
    );
}

#[test]
fn a_waiver_named_by_a_cve_covers_the_records_that_come_from_it_alone() {
    let records = [
        coming_from("ALPINE-CVE-2026-1234", &["CVE-2026-1234"]),
        coming_from(
            "CGA-aaaa-bbbb-cccc",
            &["CVE-2026-1234", "GHSA-2026-aaaa-bbbb"],
        ),
    ];

    assert_eq!(
        reach_of("CVE-2026-1234", &records),
        Ok(covering_what_comes_from_it(&[
            "ALPINE-CVE-2026-1234",
            "CGA-aaaa-bbbb-cccc"
        ]))
    );
}

#[test]
fn a_waiver_named_by_a_cve_leaves_out_a_record_that_gathers_several() {
    let records = [
        coming_from("DEBIAN-CVE-2026-1234", &["CVE-2026-1234"]),
        coming_from(SHARED, &["CVE-2026-1234", "CVE-2026-9999"]),
    ];

    assert_eq!(
        reach_of("CVE-2026-1234", &records),
        Ok(WaiverReach {
            leaves_out: vec![SHARED.to_owned()],
            ..covering_what_comes_from_it(&["DEBIAN-CVE-2026-1234"])
        })
    );
}

#[test]
fn a_waiver_leaves_out_a_record_that_aliases_one_cve_and_comes_from_another() {
    let records = [
        coming_from("DEBIAN-CVE-2026-1234", &["CVE-2026-1234"]),
        NamedAdvisory {
            upstream: vec!["CVE-2026-9999".to_owned()],
            ..standing_for("CGA-aaaa-bbbb-cccc", &["CVE-2026-1234"])
        },
    ];

    assert_eq!(
        reach_of("CVE-2026-1234", &records).map(|reach| reach.leaves_out),
        Ok(vec!["CGA-aaaa-bbbb-cccc".to_owned()])
    );
}

#[test]
fn refuses_a_waiver_named_by_a_cve_that_only_records_gathering_several_name() {
    let records = [coming_from(SHARED, &["CVE-2026-5678", "CVE-2026-9999"])];

    assert_eq!(
        reach_of("CVE-2026-5678", &records),
        Err(InvalidWaiver::SharedRecord {
            advisory: "CVE-2026-5678".to_owned(),
            records: vec![SHARED.to_owned()],
            others: vec!["CVE-2026-9999".to_owned()],
        })
    );
}

#[test]
fn accepts_a_waiver_named_by_the_record_that_gathers_several_cves() {
    let records = [coming_from(SHARED, &["CVE-2026-5678", "CVE-2026-9999"])];

    assert_eq!(reach_of(SHARED, &records), Ok(covering(&[SHARED])));
}

#[test]
fn a_distribution_s_own_id_of_a_cve_is_that_cve() {
    let records = [
        coming_from("DSA-5001-1", &["CVE-2026-1234", "DEBIAN-CVE-2026-1234"]),
        coming_from(
            "USN-9181-1",
            &["UBUNTU-CVE-2026-1234", "UBUNTU-CVE-2026-9999"],
        ),
    ];

    assert_eq!(
        reach_of("CVE-2026-1234", &records),
        Ok(WaiverReach {
            leaves_out: vec!["USN-9181-1".to_owned()],
            ..covering_what_comes_from_it(&["DSA-5001-1"])
        })
    );
}

#[test]
fn a_record_that_names_no_cve_but_two_ids_of_one_database_gathers_several_vulnerabilities() {
    let records = [
        coming_from(
            "CGA-aaaa-bbbb-cccc",
            &["GO-2026-6905", "GHSA-8r27-mm5g-38ww"],
        ),
        coming_from("CGA-dddd-eeee-ffff", &["GO-2026-6905", "GO-2026-7043"]),
    ];

    assert_eq!(
        reach_of("GO-2026-6905", &records),
        Ok(WaiverReach {
            leaves_out: vec!["CGA-dddd-eeee-ffff".to_owned()],
            ..covering_what_comes_from_it(&["CGA-aaaa-bbbb-cccc"])
        })
    );
}

#[test]
fn a_cve_published_twice_in_one_database_is_one_vulnerability() {
    let records = [coming_from(
        "CGA-aaaa-bbbb-cccc",
        &[
            "CVE-2024-27304",
            "GHSA-7jwh-3vrq-q3m8",
            "GHSA-mrww-27vc-gghv",
        ],
    )];

    assert_eq!(
        reach_of("CVE-2024-27304", &records),
        Ok(covering_what_comes_from_it(&["CGA-aaaa-bbbb-cccc"]))
    );
}

#[test]
fn a_record_whose_ids_in_one_database_are_of_two_cves_gathers_both() {
    let records = [
        coming_from("CGA-aaaa-bbbb-cccc", &["CVE-2019-9512"]),
        coming_from(
            "CGA-2j9h-pf25-8j22",
            &[
                "CVE-2019-9512",
                "CVE-2019-9514",
                "GHSA-39qc-96h7-956f",
                "GHSA-hgr8-6h9x-f7q9",
                "GO-2022-0536",
            ],
        ),
    ];

    assert_eq!(
        reach_of("CVE-2019-9512", &records).map(|reach| reach.leaves_out),
        Ok(vec!["CGA-2j9h-pf25-8j22".to_owned()])
    );
}

/// A finding waiver of a CVE, as judging `found` applies it.
fn applied_to(found: &[NamedAdvisory]) -> Waiver {
    granted(the_finding()).naming(Vec::new()).reaching(found)
}

fn covers(waiver: &Waiver, advisory: &str) -> bool {
    waiver.covers(
        DIGEST,
        REPOSITORY,
        AUTHORITY,
        &finding(advisory, OPENSSL),
        NOW,
    )
}

#[test]
fn a_waiver_of_a_cve_covers_a_record_published_after_it_that_comes_from_that_cve_alone() {
    let published_since = [coming_from("UBUNTU-CVE-2026-1234", &["CVE-2026-1234"])];

    let waiver = applied_to(&published_since);

    assert!(covers(&waiver, "UBUNTU-CVE-2026-1234"));
}

#[test]
fn a_waiver_of_a_cve_stops_covering_a_record_that_comes_to_name_another() {
    let grown_since = [coming_from(SHARED, &["CVE-2026-1234", "CVE-2026-9999"])];

    let waiver = applied_to(&grown_since);

    assert!(!covers(&waiver, SHARED));
}

#[test]
fn a_waiver_never_covers_a_record_that_comes_from_another_cve() {
    let waiver = applied_to(&[coming_from("UBUNTU-CVE-2026-9999", &["CVE-2026-9999"])]);

    assert!(!covers(&waiver, "UBUNTU-CVE-2026-9999"));
}

#[test]
fn a_waiver_granted_before_covers_the_records_it_named_and_no_other() {
    let found = [coming_from("UBUNTU-CVE-2026-1234", &["CVE-2026-1234"])];
    let before = Waiver {
        covers_upstream: false,
        ..granted(the_finding()).naming(vec!["GHSA-2026-aaaa-bbbb".to_owned()])
    };

    let waiver = before.clone().reaching(&found);

    assert_eq!(waiver, before);
}

#[test]
fn a_waiver_typed_in_small_letters_covers_what_comes_from_its_cve() {
    let small = Waiver {
        advisory: "cve-2026-1234".to_owned(),
        ..granted(the_finding())
    };

    let waiver = small.reaching(&[coming_from("UBUNTU-CVE-2026-1234", &["CVE-2026-1234"])]);

    assert!(covers(&waiver, "UBUNTU-CVE-2026-1234"));
}
