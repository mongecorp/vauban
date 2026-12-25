//! A signature cosign 2 stores under its image's tag, `sha256-<digest>.sig`, is verified against
//! the trusted root alone and kept as a fact about that image, as a referrer's is; its log entry is
//! vouched for by the log's signed promise, not by an inclusion proof.

use crate::signatures_pushed::algorithms;
use crate::support::{Held, MemoryStore};

use std::sync::Arc;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use vauban_outbox::Handler;
use vauban_provenance::infrastructure::{
    ArtefactIngestedHandler, MOST_SIGNATURES_UNDER_A_TAG, PostgresProvenance, SigstoreSignatures,
    StoredAttestations, TrustRoot,
};
use vauban_registry::contract::{ArtefactIngested, ManifestTags, PlacementsError};
use vauban_storage::contract::{BlobStore, Digest};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const IMAGE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const TRUSTED_ROOT: &[u8] = include_bytes!("../signatures/trusted_root.json");
/// cosign's own v2.4.1 release, as cosign 2 signed it under its tag: a layer signed with a key,
/// then a keyless one.
const SIGNATURES: &[u8] = include_bytes!("../signatures/cosign2-tag-signature.manifest.json");
const PAYLOAD: &[u8] = include_bytes!("../signatures/cosign2-tag-signature.payload.json");
pub(crate) const SIGNED_IMAGE: &str =
    "sha256:b03690aa52bfe94054187142fba24dc54137650682810633901767d8a3e15b31";
const COSIGN_RELEASE: &str = "keyless@projectsigstore.iam.gserviceaccount.com";
const GOOGLE: &str = "https://accounts.google.com";
pub(crate) const KEYED: usize = 0;
const KEYLESS: usize = 1;

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The tags each pushed manifest has been pushed under.
struct Tagged(Vec<String>);

impl ManifestTags for Tagged {
    async fn tags_ever_at(&self, _: &str, _: &Digest) -> Result<Vec<String>, PlacementsError> {
        Ok(self.0.clone())
    }
}

/// The tag cosign 2 stores the signatures of `image` under.
fn tag_of(image: &str) -> String {
    format!("{}.sig", image.replace(':', "-"))
}

/// Signatures pushed as `manifest` under `tag`, in a store of their own.
pub(crate) struct Pushed {
    store: Arc<MemoryStore>,
    manifest: Digest,
    tag: String,
}

async fn pushed_under(tag: &str, manifest: &[u8]) -> Pushed {
    let store = MemoryStore::default();
    let payload: Digest = format!("sha256:{}", hex(&Sha256::digest(PAYLOAD)))
        .parse()
        .expect("a digest");
    store
        .put(&payload, PAYLOAD)
        .await
        .expect("the payload is held");
    Pushed {
        manifest: store.hold(manifest.to_vec()),
        store: Arc::new(store),
        tag: tag.to_owned(),
    }
}

/// The release's signatures, as cosign 2 pushed them under its image's tag.
pub(crate) async fn released() -> Pushed {
    pushed_under(&tag_of(SIGNED_IMAGE), SIGNATURES).await
}

pub(crate) async fn deliver(pushed: &Pushed, pool: &PgPool) {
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
        StoredAttestations::new(pushed.store.clone(), Tagged(vec![pushed.tag.clone()])),
        PostgresProvenance::new(pool.clone()),
        SigstoreSignatures::new(TrustRoot::from_json(TRUSTED_ROOT).expect("the root parses")),
        Held::Somewhere,
    )
    .handle(&ingested)
    .await
    .expect("the delivery is handled");
}

/// How the signature of `layer` is told apart: by its own signature, which no other has.
pub(crate) fn signature_of(layer: usize) -> String {
    let manifest: Value = serde_json::from_slice(SIGNATURES).expect("a JSON manifest");
    let signature = manifest["layers"][layer]["annotations"]["dev.cosignproject.cosign/signature"]
        .as_str()
        .expect("a signature annotation")
        .to_owned();
    format!("sha256:{}", hex(&Sha256::digest(signature.as_bytes())))
}

/// What is kept of the signature of `layer` over `image`.
async fn kept(pool: &PgPool, image: &str, layer: usize) -> Option<Value> {
    sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('identity', identity, 'issuer', issuer, 'refusal', refusal,
                                   'assurance', assurance)
           FROM signature_fact WHERE artefact_digest = $1 AND signature_digest = $2",
    )
    .bind(image)
    .bind(signature_of(layer))
    .fetch_optional(pool)
    .await
    .expect("the facts are readable")
}

/// How many facts were kept from the signatures `manifest` carries, whichever image they name.
async fn facts_from(pool: &PgPool, manifest: &Digest) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM signature_fact WHERE bundle_digest = $1")
        .bind(manifest.to_string())
        .fetch_one(pool)
        .await
        .expect("the facts are readable")
}

async fn facts_about(pool: &PgPool, image: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM signature_fact WHERE artefact_digest = $1")
        .bind(image)
        .fetch_one(pool)
        .await
        .expect("the facts are readable")
}

/// An image digest no other spec uses.
fn another_image() -> String {
    format!(
        "sha256:{}{}",
        uuid::Uuid::now_v7().simple(),
        uuid::Uuid::now_v7().simple()
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn keeps_a_keyless_signature_stored_under_its_image_s_tag_as_verified_on_the_log_s_promise() {
    let pool = pool().await;

    deliver(&released().await, &pool).await;

    assert_eq!(
        kept(&pool, SIGNED_IMAGE, KEYLESS).await,
        Some(
            json!({ "identity": COSIGN_RELEASE, "issuer": GOOGLE, "refusal": null,
                     "assurance": "signed-promise" })
        )
    );
}

#[tokio::test]
async fn keeps_a_signature_under_a_tag_with_the_algorithms_of_its_key_and_of_the_log() {
    let pool = pool().await;

    deliver(&released().await, &pool).await;

    let signature = signature_of(KEYLESS).parse().expect("a digest");
    assert_eq!(
        algorithms(&pool, SIGNED_IMAGE, &signature).await,
        json!({ "key": "ecdsa-p256", "log": "ecdsa-p256" })
    );
}

#[tokio::test]
async fn keeps_a_signature_made_with_a_key_as_not_verified_for_that_reason() {
    let pool = pool().await;

    deliver(&released().await, &pool).await;

    assert_eq!(
        kept(&pool, SIGNED_IMAGE, KEYED).await,
        Some(
            json!({ "identity": null, "issuer": null, "refusal": "signed-with-a-key",
                     "assurance": "signed-promise" })
        )
    );
}

#[tokio::test]
async fn a_signature_under_one_image_s_tag_that_signs_another_counts_for_nothing() {
    let pool = pool().await;
    let image = another_image();

    deliver(&pushed_under(&tag_of(&image), SIGNATURES).await, &pool).await;

    assert_eq!(
        kept(&pool, &image, KEYLESS).await,
        Some(
            json!({ "identity": null, "issuer": null, "refusal": "over-another-artefact",
                     "assurance": "signed-promise" })
        )
    );
}

#[tokio::test]
async fn a_manifest_under_no_signature_tag_keeps_no_signature_fact() {
    let pool = pool().await;
    let pushed = pushed_under("latest", SIGNATURES).await;

    deliver(&pushed, &pool).await;

    assert_eq!(facts_from(&pool, &pushed.manifest).await, 0);
}

#[tokio::test]
async fn a_replayed_signature_changes_nothing() {
    let pool = pool().await;
    let image = another_image();
    let pushed = pushed_under(&tag_of(&image), SIGNATURES).await;
    deliver(&pushed, &pool).await;
    let first = facts_about(&pool, &image).await;

    deliver(&pushed, &pool).await;

    assert_eq!(facts_about(&pool, &image).await, first);
}

#[tokio::test]
async fn reads_no_more_signatures_under_a_tag_than_a_manifest_needs() {
    let pool = pool().await;
    let image = another_image();
    let mut manifest: Value = serde_json::from_slice(SIGNATURES).expect("a JSON manifest");
    let layer = manifest["layers"][KEYED].clone();
    manifest["layers"] = (0..=MOST_SIGNATURES_UNDER_A_TAG)
        .map(|n| {
            let mut layer = layer.clone();
            layer["annotations"]["dev.cosignproject.cosign/signature"] = json!(format!("{n}"));
            layer
        })
        .collect();
    let pushed = pushed_under(
        &tag_of(&image),
        &serde_json::to_vec(&manifest).expect("a JSON manifest"),
    )
    .await;

    deliver(&pushed, &pool).await;

    assert_eq!(
        facts_from(&pool, &pushed.manifest).await,
        i64::try_from(MOST_SIGNATURES_UNDER_A_TAG).expect("a small bound")
    );
}
