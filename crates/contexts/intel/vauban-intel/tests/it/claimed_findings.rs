//! The findings an SBOM's claims would have, matched on demand against the advisory set in force
//! and kept nowhere, as matching decides them for components with the same purls.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::THE_ADVISORY_SET;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::contract::{
    ArtefactCompositions, Component, CompositionQuality, Licence, Occurrence, ReadModelError,
};
use vauban_intel::application::port::{AdvisorySets, Findings, MatchingError, MatchingTurns};
use vauban_intel::application::{ClaimsMatching, match_artefact};
use vauban_intel::contract::{
    BaseScore, ClaimedFindings, FindingsOfClaims, PublishedFinding, Scoring,
};
use vauban_intel::domain::{Advisory, Finding};
use vauban_intel::infrastructure::postgres::{PostgresAdvisoryRanges, PostgresAdvisorySets};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::now_v7().simple())
}

/// A record against the npm `package` below `fixed`, of `severity`, with `rest` of its fields.
fn filed(id: &str, package: &str, fixed: &str, rest: serde_json::Value) -> Advisory {
    let mut record = serde_json::json!({
        "id": id,
        "modified": "2026-12-01T00:00:00Z",
        "database_specific": { "severity": "HIGH" },
        "affected": [{
            "package": { "ecosystem": "npm", "name": package },
            "ranges": [{
                "type": "SEMVER",
                "events": [{ "introduced": "0" }, { "fixed": fixed }],
            }],
        }],
    });
    record
        .as_object_mut()
        .expect("a record is an object")
        .extend(rest.as_object().expect("the rest is an object").clone());
    Advisory::from_osv(record.to_string().as_bytes()).expect("an OSV record")
}

/// Keeps `advisories` in one committed advisory set, and answers its version.
async fn kept(pool: &PgPool, advisories: &[Advisory]) -> i64 {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(set, "npm", advisories)
        .await
        .expect("the records are kept");
    sets.commit(set).await.expect("the set commits");
    set
}

async fn claimed(pool: &PgPool, purls: &[String]) -> FindingsOfClaims {
    ClaimsMatching::new(PostgresAdvisoryRanges::new(pool.clone()))
        .findings_claimed(purls)
        .await
        .expect("the advisories are readable")
}

fn npm(package: &str, version: &str) -> Component {
    Component {
        purl: format!("pkg:npm/{package}@{version}"),
        purl_type: "npm".to_owned(),
        namespace: None,
        name: package.to_owned(),
        version: version.to_owned(),
        licence: Licence::Undetermined,
        source: None,
    }
}

struct Composed(Vec<Occurrence>);

impl ArtefactCompositions for Composed {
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
    ) -> Result<HashMap<String, CompositionQuality>, ReadModelError> {
        unreachable!("a page of artefacts is not composed here")
    }
    async fn occurrences_among(
        &self,
        _: &[String],
    ) -> Result<HashMap<String, Vec<Occurrence>>, ReadModelError> {
        unreachable!("a page of artefacts is not composed here")
    }
}

#[derive(Default)]
struct Kept(Mutex<Vec<Finding>>);

impl Findings for Kept {
    async fn replace(&self, _: &str, _: i64, findings: &[Finding]) -> Result<(), MatchingError> {
        *self.0.lock().expect("one matching at a time") = findings.to_vec();
        Ok(())
    }
}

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

/// What matching records for an artefact holding `component`, as other contexts read it.
async fn matched(pool: &PgPool, component: Component) -> Vec<PublishedFinding> {
    let occurrence = Occurrence {
        component,
        path: String::new(),
        layer: "sha256:1111".to_owned(),
    };
    let kept = Kept::default();
    match_artefact(
        &Composed(vec![occurrence]),
        &PostgresAdvisoryRanges::new(pool.clone()),
        &kept,
        &Unshared,
        "sha256:aaaa",
        1,
    )
    .await
    .expect("the artefact is matched");
    let findings = kept.0.into_inner().expect("one matching at a time");
    findings
        .into_iter()
        .map(|finding| PublishedFinding {
            advisory: finding.advisory_id,
            feed: finding.feed,
            component: finding.component_purl,
            path: finding.path,
            severity: finding.severity,
            scoring: finding.scoring,
            fixed_version: finding.fixed_version,
            is_version_compared: finding.is_version_compared,
            is_informational: false,
        })
        .collect()
}

#[tokio::test]
async fn a_claim_finds_what_matching_records_for_a_component_of_the_same_purl() {
    let pool = pool().await;
    let package = unique("claimed");
    kept(
        &pool,
        &[filed(
            &unique("GHSA"),
            &package,
            "2.0.0",
            serde_json::json!({}),
        )],
    )
    .await;
    let component = npm(&package, "1.0.0");

    let claimed = claimed(&pool, std::slice::from_ref(&component.purl)).await;

    assert_eq!(claimed.findings, matched(&pool, component).await);
    assert_eq!(claimed.findings.len(), 1);
}

#[tokio::test]
async fn a_claim_finds_once_a_vulnerability_rustsec_and_github_both_file() {
    let pool = pool().await;
    let package = unique("claimed");
    let (rustsec, github) = (unique("RUSTSEC"), unique("GHSA"));
    let standing_for = |alias: &str| serde_json::json!({ "aliases": [alias] });
    kept(
        &pool,
        &[
            filed(&rustsec, &package, "2.0.0", standing_for(&github)),
            filed(&github, &package, "2.0.0", standing_for(&rustsec)),
        ],
    )
    .await;

    let claimed = claimed(&pool, &[format!("pkg:npm/{package}@1.0.0")]).await;

    let advisories: Vec<&str> = claimed
        .findings
        .iter()
        .map(|finding| finding.advisory.as_str())
        .collect();
    assert_eq!(advisories, [github.as_str()]);
}

#[tokio::test]
async fn a_claim_is_found_with_the_severity_and_fix_the_record_states() {
    let pool = pool().await;
    let package = unique("claimed");
    let id = unique("GHSA");
    kept(
        &pool,
        &[filed(&id, &package, "2.0.0", serde_json::json!({}))],
    )
    .await;

    let claimed = claimed(&pool, &[format!("pkg:npm/{package}@1.0.0")]).await;

    assert_eq!(
        claimed.findings,
        [PublishedFinding {
            advisory: id,
            feed: "npm".to_owned(),
            component: format!("pkg:npm/{package}@1.0.0"),
            path: String::new(),
            severity: Some("HIGH".to_owned()),
            scoring: Scoring::NoneStated,
            fixed_version: Some("2.0.0".to_owned()),
            is_version_compared: true,
            is_informational: false,
        }]
    );
}

#[tokio::test]
async fn a_claim_is_found_with_the_score_its_record_states() {
    let pool = pool().await;
    let package = unique("claimed");
    let scored = serde_json::json!({
        "severity": [
            { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N" }
        ],
    });
    kept(&pool, &[filed(&unique("GHSA"), &package, "2.0.0", scored)]).await;

    let claimed = claimed(&pool, &[format!("pkg:npm/{package}@1.0.0")]).await;

    let scores: Vec<Scoring> = claimed
        .findings
        .iter()
        .map(|finding| finding.scoring)
        .collect();
    assert_eq!(scores, vec![Scoring::read(BaseScore::new(5.4))]);
}

#[tokio::test]
async fn the_findings_of_claims_name_the_advisory_set_they_were_matched_against() {
    let pool = pool().await;
    let package = unique("claimed");
    kept(
        &pool,
        &[filed(
            &unique("GHSA"),
            &package,
            "2.0.0",
            serde_json::json!({}),
        )],
    )
    .await;
    let in_force = PostgresAdvisorySets::new(pool.clone())
        .current()
        .await
        .expect("the sets are readable");

    let claimed = claimed(&pool, &[format!("pkg:npm/{package}@1.0.0")]).await;

    assert!(
        claimed.advisory_set >= in_force,
        "{claimed:?} under {in_force}"
    );
}

#[tokio::test]
async fn a_claim_whose_version_cannot_be_ordered_finds_what_matching_records_without_comparing() {
    let pool = pool().await;
    let package = unique("claimed");
    kept(
        &pool,
        &[filed(
            &unique("GHSA"),
            &package,
            "2.0.0",
            serde_json::json!({}),
        )],
    )
    .await;
    let component = npm(&package, "1.0");

    let claimed = claimed(&pool, std::slice::from_ref(&component.purl)).await;

    assert_eq!(
        (
            claimed.findings.clone(),
            claimed.findings[0].is_version_compared
        ),
        (matched(&pool, component).await, false)
    );
}

#[tokio::test]
async fn a_claim_under_overlapping_ranges_of_one_advisory_finds_it_once_with_its_latest_fix() {
    let pool = pool().await;
    let package = unique("claimed");
    let overlapping = serde_json::json!({
        "affected": [{
            "package": { "ecosystem": "npm", "name": package },
            "ranges": [
                { "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "1.0.5" }] },
                { "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "1.4.0" }] },
            ],
        }],
    });
    kept(
        &pool,
        &[filed(&unique("GHSA"), &package, "1.0.5", overlapping)],
    )
    .await;
    let component = npm(&package, "1.0.0");

    let claimed = claimed(&pool, std::slice::from_ref(&component.purl)).await;

    let fixes: Vec<Option<String>> = claimed
        .findings
        .iter()
        .map(|finding| finding.fixed_version.clone())
        .collect();
    assert_eq!(fixes, vec![Some("1.4.0".to_owned())]);
}

#[tokio::test]
async fn a_claim_past_the_fix_finds_nothing() {
    let pool = pool().await;
    let package = unique("claimed");
    kept(
        &pool,
        &[filed(
            &unique("GHSA"),
            &package,
            "2.0.0",
            serde_json::json!({}),
        )],
    )
    .await;

    let claimed = claimed(&pool, &[format!("pkg:npm/{package}@2.0.0")]).await;

    assert_eq!(claimed.findings, []);
}

#[tokio::test]
async fn a_claim_of_a_record_withdrawn_from_its_feed_finds_nothing() {
    let pool = pool().await;
    let package = unique("claimed");
    let withdrawn = serde_json::json!({ "withdrawn": "2026-12-02T00:00:00Z" });
    kept(
        &pool,
        &[filed(&unique("GHSA"), &package, "2.0.0", withdrawn)],
    )
    .await;

    let claimed = claimed(&pool, &[format!("pkg:npm/{package}@1.0.0")]).await;

    assert_eq!(claimed.findings, []);
}

#[tokio::test]
async fn a_claim_of_a_package_type_no_ecosystem_orders_is_named_as_not_compared() {
    let pool = pool().await;
    let pypi = "pkg:pypi/requests@2.0.0".to_owned();

    let claimed = claimed(&pool, std::slice::from_ref(&pypi)).await;

    assert_eq!((claimed.findings, claimed.uncompared), (vec![], vec![pypi]));
}

#[tokio::test]
async fn a_claim_naming_no_version_is_named_as_not_compared() {
    let pool = pool().await;
    let unversioned = "pkg:npm/left-pad".to_owned();

    let claimed = claimed(&pool, std::slice::from_ref(&unversioned)).await;

    assert_eq!(
        (claimed.findings, claimed.uncompared),
        (vec![], vec![unversioned])
    );
}

#[tokio::test]
async fn what_is_not_a_package_url_is_named_as_not_compared() {
    let pool = pool().await;
    let text = "not a purl".to_owned();

    let claimed = claimed(&pool, std::slice::from_ref(&text)).await;

    assert_eq!((claimed.findings, claimed.uncompared), (vec![], vec![text]));
}

#[tokio::test]
async fn a_claim_compared_and_found_clean_is_not_named_as_not_compared() {
    let pool = pool().await;
    let package = unique("claimed");
    kept(
        &pool,
        &[filed(
            &unique("GHSA"),
            &package,
            "2.0.0",
            serde_json::json!({}),
        )],
    )
    .await;

    let claimed = claimed(&pool, &[format!("pkg:npm/{package}@2.0.0")]).await;

    assert_eq!((claimed.findings, claimed.uncompared), (vec![], vec![]));
}

#[tokio::test]
async fn a_distribution_package_claimed_without_its_source_is_named_as_not_compared() {
    let pool = pool().await;
    let libssl = "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12".to_owned();

    let claimed = claimed(&pool, std::slice::from_ref(&libssl)).await;

    assert_eq!(claimed.uncompared, vec![libssl]);
}

#[tokio::test]
async fn a_distribution_package_claimed_with_its_source_is_compared() {
    let pool = pool().await;
    let libssl =
        "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&upstream=openssl&distro=debian-12"
            .to_owned();

    let claimed = claimed(&pool, std::slice::from_ref(&libssl)).await;

    assert_eq!(claimed.uncompared, Vec::<String>::new());
}
