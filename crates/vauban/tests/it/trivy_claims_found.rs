//! What an SBOM made by Trivy claims of Debian and Alpine packages is compared with the advisories
//! filed against their source package, which composition reads from beside each purl.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::domain::SuppliedClaims;
use vauban_intel::application::ClaimsMatching;
use vauban_intel::application::port::AdvisorySets;
use vauban_intel::contract::{ClaimedFindings, FindingsOfClaims};
use vauban_intel::domain::Advisory;
use vauban_intel::infrastructure::postgres::{PostgresAdvisoryRanges, PostgresAdvisorySets};

use crate::own_database::OwnDatabase;

/// What composition reads a fixture Trivy made to claim.
fn claims_of(fixture: &str) -> Vec<String> {
    let path = format!(
        "{}/../contexts/composition/vauban-composition/tests/trivy/{fixture}",
        env!("CARGO_MANIFEST_DIR")
    );
    let document = std::fs::read(&path).expect("a fixture Trivy made");
    SuppliedClaims::read(&document)
        .expect("a readable supplied SBOM")
        .purls()
        .map(str::to_owned)
        .collect()
}

/// A record against the source package `source` of `ecosystem`, fixed in `fixed`.
fn filed_against(id: &str, ecosystem: &str, source: &str, fixed: &str) -> Advisory {
    let record = serde_json::json!({
        "id": id,
        "modified": "2026-12-01T00:00:00Z",
        "affected": [{
            "package": { "ecosystem": ecosystem, "name": source },
            "ranges": [{
                "type": "ECOSYSTEM",
                "events": [{ "introduced": "0" }, { "fixed": fixed }],
            }],
        }],
    });
    Advisory::from_osv(record.to_string().as_bytes()).expect("an OSV record")
}

/// Keeps `advisories` of `feed` in one committed advisory set.
async fn kept(pool: &PgPool, feed: &str, advisories: &[Advisory]) {
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(set, feed, advisories)
        .await
        .expect("the records are kept");
    sets.commit(set).await.expect("the set commits");
}

async fn claimed(pool: &PgPool, purls: &[String]) -> FindingsOfClaims {
    ClaimsMatching::new(PostgresAdvisoryRanges::new(pool.clone()))
        .findings_claimed(purls)
        .await
        .expect("the advisories are readable")
}

/// The advisories found among `claimed`, and what it could not compare.
fn found(claimed: FindingsOfClaims, advisory: &str) -> (bool, Vec<String>) {
    let is_found = claimed
        .findings
        .iter()
        .any(|finding| finding.advisory == advisory);
    (is_found, claimed.uncompared)
}

#[tokio::test]
async fn a_debian_package_trivy_claims_is_found_by_an_advisory_filed_against_its_source() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let advisory = format!("DSA-{}", Uuid::now_v7().simple());
    kept(
        &pool,
        "Debian",
        &[filed_against(
            &advisory,
            "Debian:12",
            "glibc",
            "2.36-9+deb12u99",
        )],
    )
    .await;

    let claimed = claimed(&pool, &claims_of("debian.cdx.json")).await;

    assert_eq!(found(claimed, &advisory), (true, Vec::new()));
}

#[tokio::test]
async fn an_alpine_package_trivy_claims_is_found_by_an_advisory_filed_against_its_source() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let advisory = format!("ALPINE-{}", Uuid::now_v7().simple());
    kept(
        &pool,
        "Alpine",
        &[filed_against(
            &advisory,
            "Alpine:v3.20",
            "openssl",
            "3.3.8-r0",
        )],
    )
    .await;

    let claimed = claimed(&pool, &claims_of("alpine.spdx.json")).await;

    assert_eq!(found(claimed, &advisory), (true, Vec::new()));
}
