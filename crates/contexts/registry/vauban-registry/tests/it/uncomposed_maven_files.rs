//! `vauban maintain` ingests again the main archives a Maven repository holds that have no
//! composition yet: those deployed before composition read them.

use std::collections::HashSet;

use crate::oci::Registry;

use sha2::{Digest as _, Sha256};
use vauban_composition_contract::{ReadModelError, RecordedCompositions};
use vauban_registry::application::ingest_uncomposed_maven_files;
use vauban_registry::domain::MavenCoordinates;
use vauban_registry::infrastructure::postgres::PostgresMavenFiles;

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

fn digest_of(bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

fn file(classifier: Option<&str>, extension: &str) -> MavenCoordinates {
    MavenCoordinates {
        group: "com.acme".to_owned(),
        artifact: "app".to_owned(),
        version: "1.0".to_owned(),
        classifier: classifier.map(str::to_owned),
        extension: extension.to_owned(),
    }
}

/// A registry whose Maven repository holds `files` of one release, deployed two hours ago, when
/// the normal path had long had its turn; and each file's digest.
async fn holding_long_ago(files: &[MavenCoordinates]) -> (Registry, Vec<String>) {
    let name = format!("java/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name};ecosystem=maven")]).await;
    let mut digests = Vec::new();
    for coordinates in files {
        let bytes = format!("a {coordinates:?} {}", uuid::Uuid::now_v7()).into_bytes();
        registry
            .deployed(None, coordinates.clone(), &bytes)
            .await
            .expect("the file is deployed");
        digests.push(digest_of(&bytes));
    }
    sqlx::query(
        "UPDATE maven_file SET deployed_at = deployed_at - interval '2 hours'
         WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
    )
    .bind(&registry.name)
    .execute(&migration_pool().await)
    .await
    .expect("the files are aged");
    (registry, digests)
}

/// The database as migrations reach it: only they may move when a file was deployed.
async fn migration_pool() -> sqlx::PgPool {
    let url = std::env::var("VAUBAN_MIGRATION_DATABASE_URL").unwrap_or_else(|_| {
        "postgres://vauban_migration:migration_pw@localhost:5432/vauban".to_owned()
    });
    sqlx::PgPool::connect(&url)
        .await
        .expect("the migration role connects")
}

async fn ingested_again(registry: &Registry, uncomposed: &[String]) -> usize {
    ingest_uncomposed_maven_files(
        &PostgresMavenFiles::new(registry.pool()),
        &ComposedBut(uncomposed.iter().cloned().collect()),
        500,
    )
    .await
    .expect("the backfill runs")
}

#[tokio::test]
async fn ingests_again_a_war_that_has_no_composition() {
    let (registry, digests) = holding_long_ago(&[file(None, "war")]).await;

    ingested_again(&registry, &digests).await;

    assert_eq!(registry.ingested(&digests[0]).await.len(), 2);
}

#[tokio::test]
async fn ingests_again_no_main_archive_that_is_composed() {
    let (registry, digests) = holding_long_ago(&[file(None, "war")]).await;

    ingested_again(&registry, &[]).await;

    assert_eq!(registry.ingested(&digests[0]).await.len(), 1);
}

#[tokio::test]
async fn ingests_again_no_pom_or_classified_file() {
    let (registry, digests) =
        holding_long_ago(&[file(None, "pom"), file(Some("sources"), "jar")]).await;

    ingested_again(&registry, &digests).await;

    assert_eq!(
        (
            registry.ingested(&digests[0]).await.len(),
            registry.ingested(&digests[1]).await.len()
        ),
        (0, 0)
    );
}

#[tokio::test]
async fn ingests_again_a_main_archive_that_never_composes_at_most_once() {
    let (registry, digests) = holding_long_ago(&[file(None, "war")]).await;

    ingested_again(&registry, &digests).await;
    ingested_again(&registry, &digests).await;

    assert_eq!(registry.ingested(&digests[0]).await.len(), 2);
}
