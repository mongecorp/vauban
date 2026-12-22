//! `vauban maintain` ingests again the npm versions held whose tarball has no composition yet:
//! those published before composition read them, or that a worker acknowledged uncomposed.

use std::collections::HashSet;

use crate::oci::Registry;

use serde_json::json;
use sha2::{Digest as _, Sha256};
use vauban_composition_contract::{ReadModelError, RecordedCompositions};
use vauban_registry::application::ingest_uncomposed_package_versions;
use vauban_registry::application::port::PackageVersions;
use vauban_registry::contract::ArtefactIngested;
use vauban_registry::domain::PublishedVersion;
use vauban_registry::infrastructure::postgres::PostgresPackageVersions;

/// Compositions recorded for every artefact but those named uncomposed.
struct ComposedBut(HashSet<String>);

impl RecordedCompositions for ComposedBut {
    async fn recorded_among(&self, digests: &[String]) -> Result<Vec<bool>, ReadModelError> {
        Ok(digests
            .iter()
            .map(|digest| !self.0.contains(digest))
            .collect())
    }
}

fn digest_of(tarball: &[u8]) -> String {
    let hex: String = Sha256::digest(tarball)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// A registry holding `left-pad` at each of `versions`, and each version's tarball digest.
async fn holding(versions: &[&str]) -> (Registry, Vec<String>) {
    let name = format!("npm/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};ecosystem=npm")]).await;
    let mut tarballs = Vec::new();
    for version in versions {
        let tarball = format!("left-pad {version} {}", uuid::Uuid::now_v7()).into_bytes();
        registry
            .published(
                None,
                PublishedVersion {
                    package: "left-pad".to_owned(),
                    version: (*version).to_owned(),
                    tarball: tarball.clone(),
                    integrity: format!("sha512-of-{version}"),
                    metadata: json!({ "name": "left-pad", "version": version }),
                    tags: Vec::new(),
                },
            )
            .await
            .unwrap();
        tarballs.push(digest_of(&tarball));
    }
    (registry, tarballs)
}

/// The same, each version published two hours ago, when the normal path had long had its turn.
async fn holding_long_ago(versions: &[&str]) -> (Registry, Vec<String>) {
    let (registry, tarballs) = holding(versions).await;
    sqlx::query(
        "UPDATE package_version SET published_at = published_at - interval '2 hours'
         WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
    )
    .bind(&registry.name)
    .execute(&registry.pool())
    .await
    .expect("the versions are aged");
    (registry, tarballs)
}

async fn ingested_again(registry: &Registry, uncomposed: &[String], limit: usize) -> usize {
    ingest_uncomposed_package_versions(
        &PostgresPackageVersions::new(registry.pool()),
        &ComposedBut(uncomposed.iter().cloned().collect()),
        limit,
    )
    .await
    .expect("the backfill runs")
}

#[tokio::test]
async fn ingests_again_a_version_whose_tarball_has_no_composition() {
    let (registry, tarballs) = holding_long_ago(&["1.0.0"]).await;

    ingested_again(&registry, &tarballs, 500).await;

    assert_eq!(registry.ingested(&tarballs[0]).await.len(), 2);
}

#[tokio::test]
async fn ingests_again_no_version_whose_tarball_is_composed() {
    let (registry, tarballs) = holding_long_ago(&["1.0.0"]).await;

    ingested_again(&registry, &[], 500).await;

    assert_eq!(registry.ingested(&tarballs[0]).await.len(), 1);
}

#[tokio::test]
async fn ingests_again_no_more_versions_a_run_than_its_limit_oldest_first() {
    let (registry, tarballs) = holding_long_ago(&["1.0.0", "1.1.0"]).await;

    let ingested = ingested_again(&registry, &tarballs, 1).await;

    assert_eq!(
        (
            ingested,
            registry.ingested(&tarballs[0]).await.len(),
            registry.ingested(&tarballs[1]).await.len()
        ),
        (1, 2, 1)
    );
}

#[tokio::test]
async fn ingests_again_no_version_published_too_recently_for_its_own_ingestion_to_have_run() {
    let (registry, tarballs) = holding(&["1.0.0"]).await;

    ingested_again(&registry, &tarballs, 500).await;

    assert_eq!(registry.ingested(&tarballs[0]).await.len(), 1);
}

#[tokio::test]
async fn ingests_again_a_version_that_never_composes_at_most_once() {
    let (registry, tarballs) = holding_long_ago(&["1.0.0"]).await;

    ingested_again(&registry, &tarballs, 500).await;
    ingested_again(&registry, &tarballs, 500).await;

    assert_eq!(registry.ingested(&tarballs[0]).await.len(), 2);
}

#[tokio::test]
async fn a_version_two_runs_find_at_once_is_ingested_again_once() {
    let (registry, tarballs) = holding_long_ago(&["1.0.0"]).await;
    let found: ArtefactIngested =
        serde_json::from_value(registry.ingested(&tarballs[0]).await.remove(0))
            .expect("an artefact.ingested event");
    let versions = PostgresPackageVersions::new(registry.pool());

    versions.ingest_again(&found).await.expect("the first run");
    versions.ingest_again(&found).await.expect("the second run");

    assert_eq!(registry.ingested(&tarballs[0]).await.len(), 2);
}
