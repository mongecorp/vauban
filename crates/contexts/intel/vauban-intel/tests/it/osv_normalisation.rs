use vauban_intel::contract::BaseScore;
use vauban_intel::domain::{Advisory, AdvisoryRange, InvalidAdvisory, UpperBound};

fn advisory(json: &str) -> Result<Advisory, InvalidAdvisory> {
    Advisory::from_osv(json.as_bytes())
}

fn range(ecosystem: &str, package: &str, introduced: &str, upper: UpperBound) -> AdvisoryRange {
    AdvisoryRange {
        ecosystem: ecosystem.to_owned(),
        package: package.to_owned(),
        introduced: introduced.to_owned(),
        upper,
    }
}

const ONE_FIXED_RANGE: &str = r#"{
  "id": "OSV-2026-0001",
  "modified": "2026-11-30T10:00:00Z",
  "aliases": ["CVE-2026-1234"],
  "affected": [{
    "package": { "ecosystem": "npm", "name": "left-pad" },
    "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "1.2.0" }, { "fixed": "1.4.7" }] }]
  }]
}"#;

#[test]
fn reads_the_identity_and_aliases_of_an_advisory() {
    let advisory = advisory(ONE_FIXED_RANGE).unwrap();
    assert_eq!(
        (advisory.id.as_str(), advisory.aliases.as_slice()),
        ("OSV-2026-0001", ["CVE-2026-1234".to_owned()].as_slice())
    );
}

#[test]
fn splits_an_affected_range_into_a_row_keyed_by_ecosystem_and_package() {
    assert_eq!(
        advisory(ONE_FIXED_RANGE).unwrap().ranges,
        vec![range(
            "npm",
            "left-pad",
            "1.2.0",
            UpperBound::Fixed("1.4.7".to_owned())
        )]
    );
}

#[test]
fn keeps_the_distribution_release_in_the_ecosystem() {
    let json = r#"{
      "id": "DSA-0001-1", "modified": "2026-11-30T10:00:00Z",
      "affected": [{
        "package": { "ecosystem": "Debian:12", "name": "openssl" },
        "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "3.0.11-1~deb12u1" }] }]
      }]
    }"#;
    assert_eq!(advisory(json).unwrap().ranges[0].ecosystem, "Debian:12");
}

#[test]
fn a_range_never_fixed_stays_open() {
    let json = r#"{
      "id": "OSV-2026-0002", "modified": "2026-11-30T10:00:00Z",
      "affected": [{
        "package": { "ecosystem": "Maven", "name": "org.example:lib" },
        "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "2.0" }] }]
      }]
    }"#;
    assert_eq!(
        advisory(json).unwrap().ranges,
        vec![range("Maven", "org.example:lib", "2.0", UpperBound::Open)]
    );
}

#[test]
fn keeps_a_last_affected_version_as_an_inclusive_bound() {
    let json = r#"{
      "id": "OSV-2026-0003", "modified": "2026-11-30T10:00:00Z",
      "affected": [{
        "package": { "ecosystem": "Alpine:v3.19", "name": "busybox" },
        "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "last_affected": "1.36.1-r15" }] }]
      }]
    }"#;
    assert_eq!(
        advisory(json).unwrap().ranges,
        vec![range(
            "Alpine:v3.19",
            "busybox",
            "0",
            UpperBound::LastAffected("1.36.1-r15".to_owned())
        )]
    );
}

#[test]
fn splits_one_range_reintroduced_after_a_fix_into_two_rows() {
    let json = r#"{
      "id": "OSV-2026-0004", "modified": "2026-11-30T10:00:00Z",
      "affected": [{
        "package": { "ecosystem": "npm", "name": "lib" },
        "ranges": [{ "type": "SEMVER", "events": [
          { "introduced": "1.0.0" }, { "fixed": "1.0.5" },
          { "introduced": "2.0.0" }, { "fixed": "2.0.1" }
        ] }]
      }]
    }"#;
    assert_eq!(
        advisory(json).unwrap().ranges,
        vec![
            range("npm", "lib", "1.0.0", UpperBound::Fixed("1.0.5".to_owned())),
            range("npm", "lib", "2.0.0", UpperBound::Fixed("2.0.1".to_owned())),
        ]
    );
}

#[test]
fn leaves_out_git_ranges_which_name_commits_rather_than_versions() {
    let json = r#"{
      "id": "OSV-2026-0005", "modified": "2026-11-30T10:00:00Z",
      "affected": [{
        "package": { "ecosystem": "npm", "name": "lib" },
        "ranges": [{ "type": "GIT", "repo": "https://example.org/lib.git",
                     "events": [{ "introduced": "0" }, { "fixed": "a1b2c3" }] }]
      }]
    }"#;
    assert_eq!(advisory(json).unwrap().ranges, vec![]);
}

#[test]
fn refuses_a_record_without_an_identifier() {
    let json = r#"{ "modified": "2026-11-30T10:00:00Z", "affected": [] }"#;
    assert!(matches!(advisory(json), Err(InvalidAdvisory(_))));
}

#[test]
fn keeps_the_record_as_the_feed_published_it() {
    let advisory = advisory(ONE_FIXED_RANGE).unwrap();
    let document: serde_json::Value = serde_json::from_slice(&advisory.document).unwrap();
    assert_eq!(document["aliases"][0], "CVE-2026-1234");
}

#[test]
fn reads_when_the_feed_last_modified_the_record() {
    assert_eq!(
        advisory(ONE_FIXED_RANGE).unwrap().modified,
        time::macros::datetime!(2026-11-30 10:00 UTC)
    );
}

#[test]
fn keeps_the_severity_the_feed_states() {
    let json = r#"{
      "id": "GHSA-0000-0000-0001", "modified": "2026-11-30T10:00:00Z",
      "database_specific": { "severity": "HIGH" },
      "affected": []
    }"#;
    assert_eq!(advisory(json).unwrap().severity.as_deref(), Some("HIGH"));
}

fn is_informational(kind: &str) -> bool {
    let record = format!(
        r#"{{
          "id": "RUSTSEC-2026-0001", "modified": "2026-11-30T10:00:00Z",
          "affected": [{{
            "package": {{ "ecosystem": "crates.io", "name": "tokio" }},
            "ranges": [{{ "type": "SEMVER", "events": [{{ "introduced": "0.0.0-0" }}] }}],
            "database_specific": {{ "informational": {kind} }}
          }}]
        }}"#
    );
    advisory(&record).unwrap().is_informational
}

#[test]
fn an_advisory_that_a_crate_is_unmaintained_is_informational() {
    assert!(is_informational(r#""unmaintained""#));
}

#[test]
fn a_notice_is_informational() {
    assert!(is_informational(r#""notice""#));
}

#[test]
fn an_advisory_that_a_crate_is_unsound_is_not_informational() {
    assert!(!is_informational(r#""unsound""#));
}

#[test]
fn a_vulnerability_is_not_informational() {
    assert!(!is_informational("null"));
}

#[test]
fn a_feed_stating_no_severity_leaves_it_unknown() {
    assert_eq!(advisory(ONE_FIXED_RANGE).unwrap().severity, None);
}

#[test]
fn a_withdrawn_record_keeps_no_affected_range() {
    let json = r#"{
      "id": "OSV-2026-0001", "modified": "2026-12-01T10:00:00Z",
      "withdrawn": "2026-12-01T10:00:00Z",
      "affected": [{
        "package": { "ecosystem": "npm", "name": "left-pad" },
        "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "1.2.0" }, { "fixed": "1.4.7" }] }]
      }]
    }"#;
    assert_eq!(advisory(json).unwrap().ranges, vec![]);
}

fn scored(vectors: &[(&str, &str)]) -> String {
    let severity: Vec<String> = vectors
        .iter()
        .map(|(kind, vector)| format!(r#"{{ "type": "{kind}", "score": "{vector}" }}"#))
        .collect();
    format!(
        r#"{{ "id": "GHSA-0000-0000-0002", "modified": "2026-11-30T10:00:00Z",
              "severity": [{}], "affected": [] }}"#,
        severity.join(", ")
    )
}

#[test]
fn reads_the_base_score_of_a_cvss_v3_vector() {
    let json = scored(&[("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")]);
    assert_eq!(advisory(&json).unwrap().score, BaseScore::new(9.8));
}

#[test]
fn reads_the_base_score_of_a_cvss_v2_vector() {
    let json = scored(&[("CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P")]);
    assert_eq!(advisory(&json).unwrap().score, BaseScore::new(7.5));
}

#[test]
fn reads_the_base_score_of_a_cvss_v4_vector() {
    let json = scored(&[(
        "CVSS_V4",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    )]);
    assert_eq!(advisory(&json).unwrap().score, BaseScore::new(9.3));
}

#[test]
fn reads_the_base_score_of_a_cvss_v4_vector_that_states_a_threat_metric() {
    let json = scored(&[(
        "CVSS_V4",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U",
    )]);
    assert_eq!(advisory(&json).unwrap().score, BaseScore::new(9.3));
}

#[test]
fn reads_the_base_score_of_a_cvss_v3_vector_that_states_temporal_metrics() {
    let json = scored(&[(
        "CVSS_V3",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C",
    )]);
    assert_eq!(advisory(&json).unwrap().score, BaseScore::new(9.8));
}

#[test]
fn keeps_the_highest_base_score_of_the_vectors_a_record_states() {
    let json = scored(&[
        ("CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P"),
        ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"),
    ]);
    assert_eq!(advisory(&json).unwrap().score, BaseScore::new(9.8));
}

#[test]
fn a_record_stating_no_vector_has_no_score() {
    assert_eq!(advisory(ONE_FIXED_RANGE).unwrap().score, None);
}

#[test]
fn a_vector_that_cannot_be_read_gives_no_score() {
    let json = scored(&[("CVSS_V3", "CVSS:3.1/AV:N/garbled")]);
    assert_eq!(advisory(&json).unwrap().score, None);
}
