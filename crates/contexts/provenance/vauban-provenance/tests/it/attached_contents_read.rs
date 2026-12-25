//! What a pushed manifest presenting itself as signatures or attestations holds is read once, as
//! it is ingested, so the registry can serve it beside the image it is attached to.

use crate::support::{Held, MemoryStore};

use std::sync::Arc;

use serde_json::json;
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use vauban_outbox::Handler;
use vauban_provenance::contract::{AttachedTo, AttachmentsReading, ProvenanceAttachments};
use vauban_provenance::infrastructure::{
    ArtefactIngestedHandler, PostgresProvenance, SigstoreSignatures, StoredAttestations, TrustRoot,
};
use vauban_registry::contract::{
    ARTEFACT_INGESTED, ArtefactIngested, ManifestTags, PlacementsError,
};
use vauban_storage::contract::{BlobStore, Digest};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const IMAGE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const TRUSTED_ROOT: &[u8] = include_bytes!("../signatures/trusted_root.json");
/// cosign's own v2.4.1 release, as cosign 2 signed it under its tag.
const SIGNATURES: &[u8] = include_bytes!("../signatures/cosign2-tag-signature.manifest.json");
const PAYLOAD: &[u8] = include_bytes!("../signatures/cosign2-tag-signature.payload.json");
const SIGNED_IMAGE: &str =
    "sha256:b03690aa52bfe94054187142fba24dc54137650682810633901767d8a3e15b31";
const SIMPLE_SIGNING: &str = "application/vnd.dev.cosign.simplesigning.v1+json";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

struct Untagged;

impl ManifestTags for Untagged {
    async fn tags_ever_at(&self, _: &str, _: &Digest) -> Result<Vec<String>, PlacementsError> {
        Ok(Vec::new())
    }
}

fn digest_of(bytes: &[u8]) -> Digest {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}").parse().expect("a digest")
}

/// A manifest pushed into a store of its own, beside the blobs it names.
struct Pushed {
    store: Arc<MemoryStore>,
    manifest: Digest,
}

async fn pushed(manifest: &[u8], blobs: &[&[u8]]) -> Pushed {
    let store = MemoryStore::default();
    for &blob in blobs {
        store
            .put(&digest_of(blob), blob)
            .await
            .expect("the blob is held");
    }
    Pushed {
        manifest: store.hold(manifest.to_vec()),
        store: Arc::new(store),
    }
}

async fn deliver(pushed: &Pushed, pool: &PgPool) {
    let ingested = serde_json::to_value(ArtefactIngested {
        repository: "library/app".to_owned(),
        digest: pushed.manifest.to_string(),
        media_type: IMAGE_MANIFEST.to_owned(),
        pushed_by: None,
        is_pulled_through: false,
        held_as: None,
    })
    .expect("a serialisable event");
    ArtefactIngestedHandler::new(
        StoredAttestations::new(pushed.store.clone(), Untagged),
        PostgresProvenance::new(pool.clone()),
        SigstoreSignatures::new(TrustRoot::from_json(TRUSTED_ROOT).expect("the root parses")),
        Held::Somewhere,
    )
    .handle(&ingested)
    .await
    .expect("the delivery is handled");
}

/// `manifest` pushed beside `blobs`, then ingested; answers its digest.
async fn ingested(manifest: &[u8], blobs: &[&[u8]], pool: &PgPool) -> Digest {
    let pushed = pushed(manifest, blobs).await;
    deliver(&pushed, pool).await;
    pushed.manifest
}

/// A manifest of one layer of `media_type`, holding `layer`.
fn holding(media_type: &str, layer: &[u8]) -> Vec<u8> {
    json!({
        "schemaVersion": 2,
        "mediaType": IMAGE_MANIFEST,
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest_of(b"{}").to_string(), "size": 2 },
        "layers": [{ "mediaType": media_type, "digest": digest_of(layer).to_string(), "size": layer.len() }],
    })
    .to_string()
    .into_bytes()
}

async fn attached_to(pool: &PgPool, manifest: &Digest) -> AttachedTo {
    PostgresProvenance::new(pool.clone())
        .attached_to(manifest)
        .await
        .expect("the attachments are readable")
}

#[tokio::test]
async fn a_manifest_of_cosign_signatures_is_attached_to_the_image_its_payload_names() {
    let pool = pool().await;

    let manifest = ingested(SIGNATURES, &[PAYLOAD], &pool).await;

    assert_eq!(
        attached_to(&pool, &manifest).await,
        AttachedTo::Image(SIGNED_IMAGE.parse().expect("a digest"))
    );
}

#[tokio::test]
async fn a_manifest_presenting_a_signature_it_does_not_hold_is_attached_to_nothing() {
    let pool = pool().await;
    let layer = b"a filesystem, not a signature";

    let manifest = ingested(&holding(SIMPLE_SIGNING, layer), &[layer], &pool).await;

    assert_eq!(attached_to(&pool, &manifest).await, AttachedTo::Nothing);
}

#[tokio::test]
async fn an_image_is_attached_to_nothing() {
    let pool = pool().await;
    let layer = b"a filesystem";

    let manifest = ingested(
        &holding("application/vnd.oci.image.layer.v1.tar", layer),
        &[layer],
        &pool,
    )
    .await;

    assert_eq!(attached_to(&pool, &manifest).await, AttachedTo::Nothing);
}

#[tokio::test]
async fn among_many_manifests_only_those_attached_to_an_image_are_answered_with_it() {
    let pool = pool().await;
    let layer = b"a filesystem among many";
    let signatures = ingested(SIGNATURES, &[PAYLOAD], &pool).await;
    let image = ingested(
        &holding("application/vnd.oci.image.layer.v1.tar", layer),
        &[layer],
        &pool,
    )
    .await;

    let attached = PostgresProvenance::new(pool)
        .attached_among(&[signatures.clone(), image])
        .await
        .expect("the attachments are readable");

    assert_eq!(
        attached,
        [(signatures, SIGNED_IMAGE.parse().expect("a digest"))]
    );
}

#[tokio::test]
async fn an_ingestion_delivered_again_changes_nothing() {
    let pool = pool().await;
    let pushed = pushed(SIGNATURES, &[PAYLOAD]).await;
    deliver(&pushed, &pool).await;

    deliver(&pushed, &pool).await;

    assert_eq!(
        attached_to(&pool, &pushed.manifest).await,
        AttachedTo::Image(SIGNED_IMAGE.parse().expect("a digest"))
    );
}

/// Announces the ingestion of a manifest of its own, which nothing delivers, and answers its digest.
async fn announced(pool: &PgPool) -> Digest {
    let named = uuid::Uuid::now_v7().to_string();
    let manifest = digest_of(named.as_bytes());
    let event = json!({ "repository": "library/app", "digest": manifest.to_string(),
                        "media_type": IMAGE_MANIFEST });
    let mut connection = pool.acquire().await.expect("a connection");
    vauban_outbox::enqueue(&mut connection, ARTEFACT_INGESTED, &event)
        .await
        .expect("the ingestion is announced");
    manifest
}

async fn taken_back(pool: &PgPool, manifest: &Digest) {
    sqlx::query("DELETE FROM outbox WHERE payload ->> 'digest' = $1")
        .bind(manifest.to_string())
        .execute(pool)
        .await
        .expect("the announcement is taken back");
}

async fn is_any_unread(pool: &PgPool, manifests: &[Digest]) -> bool {
    PostgresProvenance::new(pool.clone())
        .is_any_unread(manifests)
        .await
        .expect("the readings are readable")
}

#[tokio::test]
async fn a_manifest_is_unread_until_its_ingestion_is_handled() {
    let pool = pool().await;
    let never_announced = digest_of(b"never announced");
    let manifest = announced(&pool).await;

    let before = is_any_unread(&pool, &[never_announced.clone(), manifest.clone()]).await;
    taken_back(&pool, &manifest).await;
    let after = is_any_unread(&pool, &[never_announced, manifest]).await;

    assert_eq!((before, after), (true, false));
}

#[tokio::test]
async fn a_manifest_whose_reading_was_given_up_on_is_not_unread() {
    let pool = pool().await;
    let manifest = announced(&pool).await;
    sqlx::query("UPDATE outbox SET parked_at = now() WHERE payload ->> 'digest' = $1")
        .bind(manifest.to_string())
        .execute(&pool)
        .await
        .expect("its reading is given up on");

    let is_unread = is_any_unread(&pool, std::slice::from_ref(&manifest)).await;

    taken_back(&pool, &manifest).await;
    assert!(!is_unread);
}

#[tokio::test]
async fn a_manifest_whose_ingestion_provenance_has_not_handled_is_not_read_yet() {
    let pool = pool().await;
    let manifest = MemoryStore::default().hold(SIGNATURES.to_vec());
    let event = json!({ "repository": "library/app", "digest": manifest.to_string(),
                        "media_type": IMAGE_MANIFEST });
    let mut connection = pool.acquire().await.expect("a connection");
    vauban_outbox::enqueue(&mut connection, ARTEFACT_INGESTED, &event)
        .await
        .expect("the ingestion is announced");

    let answer = attached_to(&pool, &manifest).await;

    sqlx::query("DELETE FROM outbox WHERE payload ->> 'digest' = $1")
        .bind(manifest.to_string())
        .execute(&pool)
        .await
        .expect("the announcement is taken back");
    assert_eq!(answer, AttachedTo::NotReadYet);
}
