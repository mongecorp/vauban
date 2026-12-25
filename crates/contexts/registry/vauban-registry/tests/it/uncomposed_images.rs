//! `vauban maintain` ingests again the image manifests held that have no composition yet: those
//! pushed before composition read them as images.

use std::collections::HashSet;
use std::sync::Mutex;

use tokio::sync::Mutex as AsyncMutex;

use crate::oci::Registry;

use vauban_composition_contract::{ReadModelError, RecordedCompositions};
use vauban_identity_contract::PrincipalId;
use vauban_registry::application::ingest_uncomposed_images;
use vauban_registry::application::port::{Manifests, UncomposedManifests};
use vauban_registry::contract::ArtefactIngested;
use vauban_registry::domain::PushedManifest;
use vauban_registry::infrastructure::postgres::PostgresManifests;

/// Spec isolation: one run at a time, since a run examines every image held long enough on the
/// shared database, whichever spec pushed it.
static EXAMINING: AsyncMutex<()> = AsyncMutex::const_new(());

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

/// A registry holding one image under each of `tags`, and each image's digest.
async fn holding(tags: &[&str]) -> (Registry, Vec<String>) {
    let registry = Registry::start().await;
    let mut digests = Vec::new();
    for tag in tags {
        digests.push(registry.pushed_manifest(tag).await.1);
    }
    (registry, digests)
}

/// The same, each image pushed two hours ago, when the normal path had long had its turn; the
/// first tag pushed the earliest.
async fn holding_long_ago(tags: &[&str]) -> (Registry, Vec<String>) {
    let (registry, digests) = holding(tags).await;
    examine_what_earlier_specs_left(&registry).await;
    for (position, digest) in digests.iter().enumerate() {
        sqlx::query(
            "UPDATE manifest SET pushed_at = now() - interval '2 hours' + $2 * interval '1 second'
             WHERE artefact_id = (SELECT id FROM artefact WHERE digest = $1)",
        )
        .bind(digest)
        .bind(i32::try_from(position).expect("a few tags"))
        .execute(&registry.pool())
        .await
        .expect("the images are aged");
    }
    (registry, digests)
}

/// Spec isolation, not behaviour: the images an earlier spec aged and left waiting are examined,
/// so a run finds only the images of the spec at hand.
async fn examine_what_earlier_specs_left(registry: &Registry) {
    ingest_uncomposed_images(
        &PostgresManifests::new(registry.pool()),
        &AllComposedNoting::default(),
        10_000,
    )
    .await
    .expect("the images an earlier spec left waiting are examined");
}

async fn ingested_again(registry: &Registry, uncomposed: &[String], limit: usize) -> usize {
    ingest_uncomposed_images(
        &PostgresManifests::new(registry.pool()),
        &ComposedBut(uncomposed.iter().cloned().collect()),
        limit,
    )
    .await
    .expect("the backfill runs")
}

#[tokio::test]
async fn ingests_again_an_image_that_has_no_composition() {
    let _examining = EXAMINING.lock().await;
    let (registry, digests) = holding_long_ago(&["v1"]).await;

    ingested_again(&registry, &digests, 500).await;

    assert_eq!(registry.ingested(&digests[0]).await.len(), 2);
}

#[tokio::test]
async fn ingests_again_no_image_that_is_composed() {
    let _examining = EXAMINING.lock().await;
    let (registry, digests) = holding_long_ago(&["v1"]).await;

    ingested_again(&registry, &[], 500).await;

    assert_eq!(registry.ingested(&digests[0]).await.len(), 1);
}

#[tokio::test]
async fn ingests_again_no_more_images_a_run_than_its_limit_oldest_first() {
    let _examining = EXAMINING.lock().await;
    let (registry, digests) = holding_long_ago(&["v1", "v2"]).await;

    let ingested = ingested_again(&registry, &digests, 1).await;

    assert_eq!(
        (
            ingested,
            registry.ingested(&digests[0]).await.len(),
            registry.ingested(&digests[1]).await.len()
        ),
        (1, 2, 1)
    );
}

#[tokio::test]
async fn ingests_again_no_image_pushed_too_recently_for_its_own_ingestion_to_have_run() {
    let _examining = EXAMINING.lock().await;
    let (registry, digests) = holding(&["v1"]).await;

    ingested_again(&registry, &digests, 500).await;

    assert_eq!(registry.ingested(&digests[0]).await.len(), 1);
}

#[tokio::test]
async fn ingests_again_an_image_that_never_composes_at_most_once() {
    let _examining = EXAMINING.lock().await;
    let (registry, digests) = holding_long_ago(&["v1"]).await;

    ingested_again(&registry, &digests, 500).await;
    ingested_again(&registry, &digests, 500).await;

    assert_eq!(registry.ingested(&digests[0]).await.len(), 2);
}

#[tokio::test]
async fn an_image_two_runs_find_at_once_is_ingested_again_once() {
    let _examining = EXAMINING.lock().await;
    let (registry, digests) = holding_long_ago(&["v1"]).await;
    let found: ArtefactIngested =
        serde_json::from_value(registry.ingested(&digests[0]).await.remove(0))
            .expect("an artefact.ingested event");
    let manifests = PostgresManifests::new(registry.pool());

    manifests.ingest_again(&found).await.expect("the first run");
    manifests
        .ingest_again(&found)
        .await
        .expect("the second run");

    assert_eq!(registry.ingested(&digests[0]).await.len(), 2);
}

#[tokio::test]
async fn reaches_an_image_held_behind_more_uncomposed_manifests_than_a_run_takes() {
    let _examining = EXAMINING.lock().await;
    let (registry, digests) = holding_long_ago(&["chart-1", "chart-2", "image"]).await;

    for _ in 0..3 {
        ingested_again(&registry, &digests, 1).await;
    }

    assert_eq!(registry.ingested(&digests[2]).await.len(), 2);
}

/// Compositions recorded for every artefact, noting each one it is asked about.
#[derive(Default)]
struct AllComposedNoting(Mutex<Vec<String>>);

impl RecordedCompositions for AllComposedNoting {
    async fn recorded_among(&self, digests: &[String]) -> Result<Vec<bool>, ReadModelError> {
        self.0
            .lock()
            .expect("an unpoisoned note")
            .extend(digests.iter().cloned());
        Ok(vec![true; digests.len()])
    }
}

#[tokio::test]
async fn a_second_run_examines_none_of_the_images_a_first_found_composed() {
    let _examining = EXAMINING.lock().await;
    let (registry, digests) = holding_long_ago(&["v1", "v2"]).await;
    let manifests = PostgresManifests::new(registry.pool());
    ingest_uncomposed_images(&manifests, &AllComposedNoting::default(), 500)
        .await
        .expect("the first run");
    let second = AllComposedNoting::default();

    ingest_uncomposed_images(&manifests, &second, 500)
        .await
        .expect("the second run");

    let asked = second.0.into_inner().expect("an unpoisoned note");
    assert!(
        digests.iter().all(|digest| !asked.contains(digest)),
        "{asked:?}"
    );
}

/// An image manifest naming no config, held two hours since, as one could be before such a push
/// was refused; answers its digest.
async fn held_long_ago_without_a_config(registry: &Registry) -> String {
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [],
        "annotations": { "repository": registry.name.to_string() },
    })
    .to_string();
    let digest = registry.uploaded_blob_of(manifest.as_bytes()).await;
    let held = PushedManifest {
        repository: registry.name.parse().expect("a repository name"),
        digest: digest.parse().expect("a digest"),
        media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
        tag: None,
        subject: None,
        references: Vec::new(),
        lists: Vec::new(),
        has_attachments_to_ask: false,
        is_pulled_through: false,
        pushed_by: PrincipalId::SYSTEM,
    };
    PostgresManifests::new(registry.pool())
        .record(&held)
        .await
        .expect("the manifest is held");
    sqlx::query(
        "UPDATE manifest SET pushed_at = now() - interval '2 hours'
         WHERE artefact_id = (SELECT id FROM artefact WHERE digest = $1)",
    )
    .bind(&digest)
    .execute(&registry.pool())
    .await
    .expect("the manifest is aged");
    digest
}

#[tokio::test]
async fn ingests_again_an_image_held_before_that_names_no_config() {
    let _examining = EXAMINING.lock().await;
    let registry = Registry::start().await;
    examine_what_earlier_specs_left(&registry).await;
    let held = held_long_ago_without_a_config(&registry).await;

    ingested_again(&registry, std::slice::from_ref(&held), 500).await;

    assert_eq!(registry.ingested(&held).await.len(), 2);
}
