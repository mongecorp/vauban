//! Composition attaches each artefact's canonical SBOM to it as a referrer once its composition is
//! recorded, the same document however often the outbox delivers.

use crate::support;

use std::sync::{Arc, Mutex};

use serde_json::Value;
use sqlx::PgPool;
use support::{DPKG_STATUS, Entry, Held, IMAGE_MANIFEST, MemoryStore, image_manifest, layer};
use vauban_composition::contract::{ArtefactCompositions, COMPOSITION_RECORDED};
use vauban_composition::domain::{Composer, Extractor, Sbom, SbomAttachment, TraversalLimits};
use vauban_composition::infrastructure::{
    ArtefactIngestedHandler, CompositionRecordedHandler, PostgresCompositionRecords,
    StoredImageManifests, StoredLayerTraversal, TemporaryRpmSqlite,
};
use vauban_outbox::{Delivered, Handler};
use vauban_registry::contract::{
    ArtefactIngested, AttachError, AttachReferrer, NPM_TARBALL, ReferrerDocument,
};
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const REPOSITORY: &str = "library/debian";
const ONE_PACKAGE: &[u8] =
    b"Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.3\n";
async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// Keeps what it is asked to attach, or refuses every attach when `refusing`, and any of
/// `no_longer_held` as its repository would once the artefact is gone.
#[derive(Default, Clone)]
struct RecordingAttachment {
    attached: Arc<Mutex<Vec<ReferrerDocument>>>,
    refusing: bool,
    no_longer_held: Option<String>,
    incomplete: Option<String>,
}

impl RecordingAttachment {
    fn attached(&self) -> Vec<ReferrerDocument> {
        self.attached
            .lock()
            .expect("no test panics holding it")
            .clone()
    }
}

impl AttachReferrer for RecordingAttachment {
    async fn attach(&self, document: &ReferrerDocument) -> Result<Digest, AttachError> {
        if self.refusing {
            return Err(AttachError::QuotaExceeded);
        }
        if self.no_longer_held.as_deref() == Some(&document.subject.to_string()) {
            return Err(AttachError::SubjectNotHeld(document.subject.clone()));
        }
        if self.incomplete.as_deref() == Some(&document.subject.to_string()) {
            return Err(AttachError::SubjectIncomplete(document.subject.clone()));
        }
        self.attached
            .lock()
            .expect("no test panics holding it")
            .push(document.clone());
        Ok(document.subject.clone())
    }
}

/// Composes an image of `layers` as the registry's `artefact.ingested` would have it, and answers
/// its digest.
async fn composed(pool: &PgPool, layers: &[Vec<u8>]) -> String {
    let (store, layer_digests) = MemoryStore::of(layers);
    let digest = store
        .hold_manifest(image_manifest(&layer_digests))
        .to_string();
    let store = Arc::new(store);
    let traversal = StoredLayerTraversal::new(store.clone(), TraversalLimits::default());
    let composer = Composer::new(
        StoredImageManifests::new(store),
        Extractor::new(traversal, TemporaryRpmSqlite::default()),
        PostgresCompositionRecords::new(pool.clone()),
        Held::As(IMAGE_MANIFEST),
    );
    let ingested = serde_json::to_value(ArtefactIngested {
        repository: REPOSITORY.to_owned(),
        digest: digest.clone(),
        media_type: support::IMAGE_MANIFEST.to_owned(),
        pushed_by: None,
        is_pulled_through: false,
        held_as: None,
    })
    .expect("a serialisable event");
    ArtefactIngestedHandler::new(composer)
        .handle(&ingested)
        .await
        .expect("the image is composed");
    digest
}

/// Composes an npm tarball as the registry's `artefact.ingested` would have it, and answers its
/// digest.
async fn composed_tarball(pool: &PgPool) -> String {
    let store = MemoryStore::default();
    let digest = store
        .hold_manifest(layer(&[Entry::File(
            "package/package.json",
            br#"{"name":"left-pad","version":"1.0.0"}"#,
        )]))
        .to_string();
    let store = Arc::new(store);
    let traversal = StoredLayerTraversal::new(store.clone(), TraversalLimits::default());
    let composer = Composer::new(
        StoredImageManifests::new(store),
        Extractor::new(traversal, TemporaryRpmSqlite::default()),
        PostgresCompositionRecords::new(pool.clone()),
        Held::As(IMAGE_MANIFEST),
    );
    let ingested = serde_json::to_value(ArtefactIngested {
        repository: "npm/js".to_owned(),
        digest: digest.clone(),
        media_type: NPM_TARBALL.to_owned(),
        pushed_by: None,
        is_pulled_through: false,
        held_as: None,
    })
    .expect("a serialisable event");
    ArtefactIngestedHandler::new(composer)
        .handle(&ingested)
        .await
        .expect("the tarball is composed");
    digest
}

async fn published(pool: &PgPool, topic: &str, digest: &str) -> Value {
    sqlx::query_scalar("SELECT payload FROM outbox WHERE topic = $1 AND payload->>'digest' = $2")
        .bind(topic)
        .bind(digest)
        .fetch_one(pool)
        .await
        .expect("composition published the event")
}

fn handler(pool: &PgPool, attachment: RecordingAttachment) -> impl Handler {
    let compositions = PostgresCompositionRecords::new(pool.clone());
    CompositionRecordedHandler::new(SbomAttachment::new(compositions, attachment))
}

async fn canonical_sbom_of(pool: &PgPool, digest: &str) -> Vec<u8> {
    let compositions = PostgresCompositionRecords::new(pool.clone());
    let quality = compositions.quality(digest).await.expect("readable");
    let occurrences = compositions.occurrences(digest).await.expect("readable");
    let facts_version = compositions.facts_version(digest).await.expect("readable");
    let subject: Digest = digest.parse().expect("a digest");
    let quality = quality.expect("the composition is recorded");
    Sbom::canonical(&subject, facts_version, &quality, &occurrences)
        .as_bytes()
        .to_vec()
}

#[tokio::test]
async fn attaches_the_canonical_sbom_to_the_artefact_in_its_repository() {
    let pool = pool().await;
    let digest = composed(&pool, &[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]).await;
    let attachment = RecordingAttachment::default();
    let recorded = published(&pool, COMPOSITION_RECORDED, &digest).await;
    handler(&pool, attachment.clone())
        .handle(&recorded)
        .await
        .expect("the delivery is handled");
    let attached = attachment.attached();
    assert_eq!(
        attached,
        [ReferrerDocument {
            repository: REPOSITORY.to_owned(),
            subject: digest.parse().expect("a digest"),
            artifact_type: Sbom::MEDIA_TYPE.to_owned(),
            media_type: Sbom::MEDIA_TYPE.to_owned(),
            content: canonical_sbom_of(&pool, &digest).await,
            file_name: Sbom::FILE_NAME.to_owned(),
        }]
    );
}

#[tokio::test]
async fn an_npm_tarball_s_composition_attaches_nothing_and_its_delivery_succeeds() {
    let pool = pool().await;
    let digest = composed_tarball(&pool).await;
    let attachment = RecordingAttachment::default();
    let recorded = published(&pool, COMPOSITION_RECORDED, &digest).await;

    let handled = handler(&pool, attachment.clone()).handle(&recorded).await;

    assert!(handled.is_ok(), "{handled:?}");
    assert_eq!(attachment.attached(), []);
}

#[tokio::test]
async fn a_composition_recorded_before_it_named_its_media_type_still_attaches() {
    let pool = pool().await;
    let digest = composed(&pool, &[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]).await;
    let attachment = RecordingAttachment::default();
    let mut recorded = published(&pool, COMPOSITION_RECORDED, &digest).await;
    recorded
        .as_object_mut()
        .expect("an event object")
        .remove("media_type");

    handler(&pool, attachment.clone())
        .handle(&recorded)
        .await
        .expect("the delivery is handled");

    assert_eq!(attachment.attached().len(), 1);
}

#[tokio::test]
async fn a_replayed_delivery_attaches_the_same_document() {
    let pool = pool().await;
    let digest = composed(&pool, &[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]).await;
    let attachment = RecordingAttachment::default();
    let recorded = published(&pool, COMPOSITION_RECORDED, &digest).await;
    let handler = handler(&pool, attachment.clone());
    for _ in 0..2 {
        handler
            .handle(&recorded)
            .await
            .expect("the delivery is handled");
    }
    let attached = attachment.attached();
    assert_eq!(attached[0], attached[1]);
}

#[tokio::test]
async fn an_undetermined_composition_has_its_sbom_attached_too() {
    let pool = pool().await;
    let digest = composed(&pool, &[layer(&[Entry::File("hello", b"\x7fELF")])]).await;
    let attachment = RecordingAttachment::default();
    let recorded = published(&pool, COMPOSITION_RECORDED, &digest).await;
    handler(&pool, attachment.clone())
        .handle(&recorded)
        .await
        .expect("the delivery is handled");
    let content = attachment.attached()[0].content.clone();
    let sbom: Value = serde_json::from_slice(&content).expect("JSON");
    assert_eq!(sbom["compositions"][0]["aggregate"], "unknown");
}

#[tokio::test]
async fn a_refused_attach_fails_the_delivery_so_it_is_retried() {
    let pool = pool().await;
    let digest = composed(&pool, &[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]).await;
    let refusing = RecordingAttachment {
        refusing: true,
        ..RecordingAttachment::default()
    };
    let recorded = published(&pool, COMPOSITION_RECORDED, &digest).await;
    let handled = handler(&pool, refusing).handle(&recorded).await;
    assert!(handled.is_err());
}

async fn enqueued(pool: &PgPool, topic: &str, payload: &Value) {
    let mut connection = pool.acquire().await.expect("a connection");
    vauban_outbox::enqueue(&mut connection, topic, payload)
        .await
        .expect("the event is enqueued");
}

/// A worker attaching through `attachment`, and the topic of its own it takes
/// `composition.recorded` on.
fn sbom_worker(pool: &PgPool, attachment: RecordingAttachment) -> (vauban_outbox::Worker, String) {
    let topic = format!("test.{}", uuid::Uuid::now_v7().simple());
    let worker = vauban_outbox::Worker::new(pool.clone(), std::time::Duration::from_secs(30))
        .subscribe(
            &topic,
            "composition",
            CompositionRecordedHandler::new(SbomAttachment::new(
                PostgresCompositionRecords::new(pool.clone()),
                attachment,
            )),
        );
    (worker, topic)
}

/// Delivers `composition.recorded` for `digest` through `attachment`.
async fn delivered(pool: &PgPool, attachment: RecordingAttachment, digest: &str) -> Delivered {
    let (worker, topic) = sbom_worker(pool, attachment);
    enqueued(
        pool,
        &topic,
        &published(pool, COMPOSITION_RECORDED, digest).await,
    )
    .await;
    worker
        .deliver_next()
        .await
        .expect("the outbox is reachable")
        .expect("the event is due")
}

#[tokio::test]
async fn an_artefact_its_repository_no_longer_holds_ends_delivered() {
    let pool = pool().await;
    let gone = composed(&pool, &[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]).await;
    let attachment = RecordingAttachment {
        no_longer_held: Some(gone.clone()),
        ..RecordingAttachment::default()
    };

    let delivered = delivered(&pool, attachment, &gone).await;

    assert_eq!(delivered, Delivered::Handled);
}

#[tokio::test]
async fn an_artefact_its_repository_no_longer_holds_has_nothing_attached() {
    let pool = pool().await;
    let gone = composed(&pool, &[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]).await;
    let attachment = RecordingAttachment {
        no_longer_held: Some(gone.clone()),
        ..RecordingAttachment::default()
    };

    delivered(&pool, attachment.clone(), &gone).await;

    assert!(attachment.attached().is_empty());
}

#[tokio::test]
async fn a_held_artefact_missing_a_part_of_itself_is_retried() {
    let pool = pool().await;
    let incomplete = composed(&pool, &[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]).await;
    let attachment = RecordingAttachment {
        incomplete: Some(incomplete.clone()),
        ..RecordingAttachment::default()
    };

    let delivered = delivered(&pool, attachment, &incomplete).await;

    assert_eq!(delivered, Delivered::Retried);
}

#[tokio::test]
async fn a_delivery_given_up_on_an_artefact_no_longer_held_ends_delivered_once_released() {
    let pool = pool().await;
    let gone = composed(&pool, &[layer(&[Entry::File(DPKG_STATUS, ONE_PACKAGE)])]).await;
    let attachment = RecordingAttachment {
        no_longer_held: Some(gone.clone()),
        ..RecordingAttachment::default()
    };
    let (worker, topic) = sbom_worker(&pool, attachment);
    enqueued(
        &pool,
        &topic,
        &published(&pool, COMPOSITION_RECORDED, &gone).await,
    )
    .await;
    sqlx::query(
        "UPDATE outbox SET parked_at = now(), failure = 'the repository does not hold it'
          WHERE topic = $1",
    )
    .bind(&topic)
    .execute(&pool)
    .await
    .expect("an earlier release gave the delivery up");
    worker
        .deliver_next()
        .await
        .expect("the outbox is reachable");
    sqlx::query("UPDATE outbox_delivery SET parked_at = NULL, attempts = 0 WHERE topic = $1")
        .bind(&topic)
        .execute(&pool)
        .await
        .expect("the operator releases it");

    let delivered = worker
        .deliver_next()
        .await
        .expect("the outbox is reachable");

    assert_eq!(delivered, Some(Delivered::Handled));
}
