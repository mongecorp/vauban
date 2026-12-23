use std::collections::HashMap;
use std::sync::Mutex;
use vauban_intel::contract::Scoring;

use vauban_composition::contract::{
    ArtefactCompositions, Component, CompositionQuality, Licence, Occurrence, ReadModelError,
};
use vauban_intel::application::port::{
    FiledRange, Findings, MatchArtefact, MatchingError, MatchingTurns, RangesByKey,
};
use vauban_intel::application::{ArtefactMatching, match_artefact};
use vauban_intel::domain::{AdvisoryRange, Candidate, Finding, UpperBound};

const DIGEST: &str = "sha256:aaaa";

struct Composition(Vec<Occurrence>);

impl ArtefactCompositions for Composition {
    async fn quality(&self, _: &str) -> Result<Option<CompositionQuality>, ReadModelError> {
        Ok(Some(CompositionQuality::Complete))
    }
    async fn occurrences(&self, _: &str) -> Result<Vec<Occurrence>, ReadModelError> {
        Ok(self.0.clone())
    }
    async fn facts_version(&self, _: &str) -> Result<i64, ReadModelError> {
        Ok(1)
    }
    async fn quality_among(
        &self,
        _: &[String],
    ) -> Result<std::collections::HashMap<String, CompositionQuality>, ReadModelError> {
        unreachable!("a page of artefacts is not composed here")
    }
    async fn occurrences_among(
        &self,
        _: &[String],
    ) -> Result<std::collections::HashMap<String, Vec<Occurrence>>, ReadModelError> {
        unreachable!("a page of artefacts is not composed here")
    }
}

struct Ranges(Vec<FiledRange>);

impl RangesByKey for Ranges {
    async fn filed_under(
        &self,
        ecosystem: &str,
        package: &str,
    ) -> Result<Vec<FiledRange>, MatchingError> {
        Ok(self
            .0
            .iter()
            .filter(|filed| filed.range.ecosystem == ecosystem && filed.range.package == package)
            .cloned()
            .collect())
    }
}

#[derive(Default)]
struct Kept(Mutex<HashMap<String, Vec<Finding>>>);

impl Findings for Kept {
    async fn replace(
        &self,
        digest: &str,
        _facts_version: i64,
        findings: &[Finding],
    ) -> Result<(), MatchingError> {
        self.0
            .lock()
            .unwrap()
            .insert(digest.to_owned(), findings.to_vec());
        Ok(())
    }
}

/// A turn is always free: these tests run one matching at a time.
struct Unshared;

impl MatchingTurns for Unshared {
    type Turn = ();

    async fn shared(&self) -> Result<(), MatchingError> {
        Ok(())
    }

    async fn exclusive(&self) -> Result<(), MatchingError> {
        Ok(())
    }
}

fn openssl_at(path: &str, version: &str) -> Occurrence {
    Occurrence {
        component: Component {
            purl: format!("pkg:deb/debian/openssl@{version}?distro=debian-12"),
            purl_type: "deb".to_owned(),
            namespace: Some("debian".to_owned()),
            name: "openssl".to_owned(),
            version: version.to_owned(),
            licence: Licence::Undetermined,
            source: None,
        },
        path: path.to_owned(),
        layer: "sha256:1111".to_owned(),
    }
}

fn filed(advisory_id: &str, fixed: &str) -> FiledRange {
    FiledRange {
        feed: "Debian".to_owned(),
        advisory_id: advisory_id.to_owned(),
        severity: Some("HIGH".to_owned()),
        scoring: Scoring::NotScoredYet,
        range: AdvisoryRange {
            ecosystem: "Debian:12".to_owned(),
            package: "openssl".to_owned(),
            introduced: "0".to_owned(),
            upper: UpperBound::Fixed(fixed.to_owned()),
        },
    }
}

async fn findings_of(occurrences: Vec<Occurrence>, ranges: Vec<FiledRange>) -> Vec<Finding> {
    let kept = Kept::default();
    match_artefact(
        &Composition(occurrences),
        &Ranges(ranges),
        &kept,
        &Unshared,
        DIGEST,
        1,
    )
    .await
    .expect("matching runs");
    kept.0.lock().unwrap().remove(DIGEST).unwrap_or_default()
}

#[tokio::test]
async fn a_finding_names_the_advisory_component_path_feed_severity_and_fix() {
    let findings = findings_of(
        vec![openssl_at("/var/lib/dpkg/status", "3.0.9-1")],
        vec![filed("DSA-5532-1", "3.0.11-1~deb12u1")],
    )
    .await;
    assert_eq!(
        findings,
        vec![Finding {
            artefact_digest: DIGEST.to_owned(),
            component_purl: "pkg:deb/debian/openssl@3.0.9-1?distro=debian-12".to_owned(),
            path: "/var/lib/dpkg/status".to_owned(),
            feed: "Debian".to_owned(),
            advisory_id: "DSA-5532-1".to_owned(),
            severity: Some("HIGH".to_owned()),
            scoring: Scoring::NotScoredYet,
            fixed_version: Some("3.0.11-1~deb12u1".to_owned()),
            is_version_compared: true,
        }]
    );
}

#[tokio::test]
async fn a_finding_of_a_version_that_cannot_be_ordered_says_it_was_not_compared() {
    let findings = findings_of(
        vec![openssl_at("/var/lib/dpkg/status", "3.0.9_1")],
        vec![filed("DSA-5532-1", "3.0.11-1~deb12u1")],
    )
    .await;
    let compared: Vec<bool> = findings
        .iter()
        .map(|finding| finding.is_version_compared)
        .collect();
    assert_eq!(compared, vec![false]);
}

#[tokio::test]
async fn a_finding_under_a_bound_that_cannot_be_ordered_says_it_was_not_compared() {
    let findings = findings_of(
        vec![openssl_at("/var/lib/dpkg/status", "3.0.12-1")],
        vec![filed("DSA-5532-1", "3.0.11-")],
    )
    .await;
    let compared: Vec<bool> = findings
        .iter()
        .map(|finding| finding.is_version_compared)
        .collect();
    assert_eq!(compared, vec![false]);
}

#[tokio::test]
async fn a_finding_whose_version_was_not_compared_names_the_fix_its_advisory_names() {
    let findings = findings_of(
        vec![openssl_at("/var/lib/dpkg/status", "3.0.9_1")],
        vec![filed("DSA-5532-1", "3.0.11-1~deb12u1")],
    )
    .await;
    let fixes: Vec<Option<String>> = findings
        .iter()
        .map(|finding| finding.fixed_version.clone())
        .collect();
    assert_eq!(fixes, vec![Some("3.0.11-1~deb12u1".to_owned())]);
}

/// `advisory_id` on two branches of openssl: before 3.0.5-1, and from 3.1.0-1 before 3.1.4-1.
fn on_two_branches(advisory_id: &str) -> Vec<FiledRange> {
    let branch = |introduced: &str, fixed: &str| FiledRange {
        range: AdvisoryRange {
            introduced: introduced.to_owned(),
            ..filed(advisory_id, fixed).range
        },
        ..filed(advisory_id, fixed)
    };
    vec![branch("0", "3.0.5-1"), branch("3.1.0-1", "3.1.4-1")]
}

#[tokio::test]
async fn a_version_that_cannot_be_ordered_is_found_once_by_an_advisory_on_two_branches() {
    let findings = findings_of(
        vec![openssl_at("/var/lib/dpkg/status", "3.0.9_1")],
        on_two_branches("DSA-1"),
    )
    .await;
    assert_eq!(findings.len(), 1);
}

#[tokio::test]
async fn a_finding_names_the_fix_of_the_branch_its_version_was_compared_with() {
    let findings = findings_of(
        vec![openssl_at("/var/lib/dpkg/status", "3.1.2-1")],
        on_two_branches("DSA-1"),
    )
    .await;
    let fixes: Vec<Option<String>> = findings
        .iter()
        .map(|finding| finding.fixed_version.clone())
        .collect();
    assert_eq!(fixes, vec![Some("3.1.4-1".to_owned())]);
}

#[tokio::test]
async fn a_version_that_cannot_be_ordered_names_the_latest_fix_of_an_advisory_on_two_branches() {
    let findings = findings_of(
        vec![openssl_at("/var/lib/dpkg/status", "3.0.9_1")],
        on_two_branches("DSA-1"),
    )
    .await;
    let fixes: Vec<Option<String>> = findings
        .iter()
        .map(|finding| finding.fixed_version.clone())
        .collect();
    assert_eq!(fixes, vec![Some("3.1.4-1".to_owned())]);
}

/// `advisory_id` twice over openssl: before 3.0.5-1, and before 3.1.4-1, in that order.
fn overlapping(advisory_id: &str) -> Vec<FiledRange> {
    vec![filed(advisory_id, "3.0.5-1"), filed(advisory_id, "3.1.4-1")]
}

#[tokio::test]
async fn overlapping_ranges_of_one_advisory_name_its_latest_fix_whichever_comes_first() {
    let version = || vec![openssl_at("/var/lib/dpkg/status", "3.0.2-1")];
    let in_order = findings_of(version(), overlapping("DSA-1")).await;
    let reversed = findings_of(version(), overlapping("DSA-1").into_iter().rev().collect()).await;
    let fixes = |findings: &[Finding]| -> Vec<Option<String>> {
        findings
            .iter()
            .map(|finding| finding.fixed_version.clone())
            .collect()
    };
    assert_eq!(
        (fixes(&in_order), fixes(&reversed)),
        (
            vec![Some("3.1.4-1".to_owned())],
            vec![Some("3.1.4-1".to_owned())]
        )
    );
}

/// The fix named for a version that cannot be ordered, under `fixes` of one advisory in that order.
async fn fix_named_under(fixes: &[&str]) -> Vec<Option<String>> {
    let ranges = fixes.iter().map(|fixed| filed("DSA-1", fixed)).collect();
    findings_of(vec![openssl_at("/var/lib/dpkg/status", "3.0.9_1")], ranges)
        .await
        .into_iter()
        .map(|finding| finding.fixed_version)
        .collect()
}

#[tokio::test]
async fn the_latest_fix_that_can_be_ordered_is_named_whichever_order_the_fixes_come_in() {
    let named = [
        fix_named_under(&["3.0.11-1", "3.0.9-1", "3.0.5_1"]).await,
        fix_named_under(&["3.0.11-1", "3.0.5_1", "3.0.9-1"]).await,
        fix_named_under(&["3.0.9-1", "3.0.11-1", "3.0.5_1"]).await,
        fix_named_under(&["3.0.9-1", "3.0.5_1", "3.0.11-1"]).await,
        fix_named_under(&["3.0.5_1", "3.0.11-1", "3.0.9-1"]).await,
        fix_named_under(&["3.0.5_1", "3.0.9-1", "3.0.11-1"]).await,
    ];
    assert_eq!(named, [(); 6].map(|_| vec![Some("3.0.11-1".to_owned())]));
}

#[tokio::test]
async fn many_ranges_of_one_advisory_with_fixes_some_of_which_cannot_be_ordered_find_it_once() {
    let fixes: Vec<String> = (1..=40)
        .map(|patch| match patch % 3 {
            0 => format!("3.0.{patch}_1"),
            _ => format!("3.0.{patch}-1"),
        })
        .collect();
    let fixes: Vec<&str> = fixes.iter().map(String::as_str).collect();

    assert_eq!(
        fix_named_under(&fixes).await,
        vec![Some("3.0.40-1".to_owned())]
    );
}

#[tokio::test]
async fn a_component_past_the_fix_has_no_finding() {
    let findings = findings_of(
        vec![openssl_at("/var/lib/dpkg/status", "3.0.11-1~deb12u1")],
        vec![filed("DSA-5532-1", "3.0.11-1~deb12u1")],
    )
    .await;
    assert_eq!(findings, vec![]);
}

#[tokio::test]
async fn the_same_inputs_give_the_same_findings_in_the_same_order() {
    let occurrences = vec![
        openssl_at("/b/status", "3.0.9-1"),
        openssl_at("/a/status", "3.0.9-1"),
    ];
    let ranges = vec![filed("DSA-2", "3.0.11-1"), filed("DSA-1", "3.0.11-1")];
    let reversed_occurrences = occurrences.iter().rev().cloned().collect();
    let reversed_ranges = ranges.iter().rev().cloned().collect();
    assert_eq!(
        findings_of(occurrences, ranges).await,
        findings_of(reversed_occurrences, reversed_ranges).await
    );
}

#[tokio::test]
async fn matching_an_artefact_again_replaces_its_findings() {
    let kept = Kept::default();
    let composition = Composition(vec![openssl_at("/var/lib/dpkg/status", "3.0.9-1")]);
    match_artefact(
        &composition,
        &Ranges(vec![filed("DSA-1", "3.0.11-1")]),
        &kept,
        &Unshared,
        DIGEST,
        1,
    )
    .await
    .unwrap();
    match_artefact(&composition, &Ranges(vec![]), &kept, &Unshared, DIGEST, 1)
        .await
        .unwrap();
    assert_eq!(kept.0.lock().unwrap().get(DIGEST), Some(&vec![]));
}

#[tokio::test]
async fn a_distribution_package_whose_purl_names_no_release_has_no_finding() {
    let mut without_release = openssl_at("/var/lib/dpkg/status", "3.0.9-1");
    without_release.component.purl = "pkg:deb/debian/openssl@3.0.9-1?arch=amd64".to_owned();
    let findings = findings_of(vec![without_release], vec![filed("DSA-1", "3.0.11-1")]).await;
    assert_eq!(findings, vec![]);
}

#[test]
fn a_package_of_another_distribution_is_keyed_under_none_of_debian_s_or_alpine_s() {
    let mut ubuntu = openssl_at("/var/lib/dpkg/status", "3.0.9-1").component;
    ubuntu.purl = "pkg:deb/ubuntu/openssl@3.0.9-1?distro=ubuntu-22.04".to_owned();
    ubuntu.namespace = Some("ubuntu".to_owned());

    assert_eq!(Candidate::from(&ubuntu).advisory_key(), None);
}

#[tokio::test]
async fn matching_composed_over_its_ports_answers_the_in_port() {
    let matching = ArtefactMatching {
        compositions: Composition(vec![openssl_at("/var/lib/dpkg/status", "3.0.9-1")]),
        ranges: Ranges(vec![filed("DSA-1", "3.0.11-1")]),
        findings: Kept::default(),
        turns: Unshared,
    };
    matching.match_artefact(DIGEST, 1).await.unwrap();
    assert_eq!(matching.findings.0.lock().unwrap()[DIGEST].len(), 1);
}

#[tokio::test]
async fn a_binary_package_is_matched_by_the_advisories_of_its_source_package() {
    let libssl = Occurrence {
        component: Component {
            purl: "pkg:deb/debian/libssl3@3.0.9-1?distro=debian-12".to_owned(),
            name: "libssl3".to_owned(),
            source: Some("openssl".to_owned()),
            ..openssl_at("/var/lib/dpkg/status", "3.0.9-1").component
        },
        ..openssl_at("/var/lib/dpkg/status", "3.0.9-1")
    };
    let findings = findings_of(vec![libssl], vec![filed("DSA-5532-1", "3.0.11-1~deb12u1")]).await;
    assert_eq!(
        findings
            .iter()
            .map(|finding| (
                finding.component_purl.as_str(),
                finding.advisory_id.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![(
            "pkg:deb/debian/libssl3@3.0.9-1?distro=debian-12",
            "DSA-5532-1"
        )]
    );
}
