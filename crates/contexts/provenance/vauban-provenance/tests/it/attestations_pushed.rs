//! A SLSA v1 provenance pushed as a referrer of an image is kept as what it claims about that
//! image — its builder and its source — moving the revision of the image's provenance, and
//! announcing that it changed.

use crate::support::{Held, MemoryStore, Untagged};

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sqlx::PgPool;
use vauban_outbox::Handler;
use vauban_provenance::contract::{
    ClaimedLevels, HeldUnder, PROVENANCE_CHANGED, ProvenanceClaims, ProvenanceRevisions,
};
use vauban_provenance::infrastructure::{
    ArtefactIngestedHandler, PostgresProvenance, SIGSTORE_PUBLIC_ROOT, SigstoreSignatures,
    StoredAttestations, TrustRoot,
};
use vauban_registry::contract::{ArtefactIngested, NPM_TARBALL};
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const IMAGE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const BUNDLE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
const BUILDER: &str = "https://github.com/actions/runner/github-hosted";
const VERIFIER: &str = "https://example.org/verifier";
const LEVEL: &str = "SLSA_BUILD_LEVEL_3";
const SOURCE: &str = "git+https://example.org/app@refs/heads/main";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// An image and the provenance attested for it, in one store.
struct Attested {
    store: Arc<MemoryStore>,
    image: Digest,
    attestation: Digest,
}

fn provenance_bundle(image: &Digest) -> Vec<u8> {
    bundle_of(
        image,
        "https://slsa.dev/provenance/v1",
        &json!({
            "buildDefinition": { "buildType": "https://example.org/build/v1",
                                 "resolvedDependencies": [{ "uri": SOURCE }] },
            "runDetails": { "builder": { "id": BUILDER } }
        }),
    )
}

fn summary_bundle(image: &Digest) -> Vec<u8> {
    bundle_of(
        image,
        "https://slsa.dev/verification_summary/v1",
        &json!({
            "verifier": { "id": VERIFIER },
            "verificationResult": "PASSED",
            "verifiedLevels": [LEVEL]
        }),
    )
}

fn bundle_of(image: &Digest, predicate_type: &str, predicate: &Value) -> Vec<u8> {
    let statement = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "app", "digest": { "sha256": image.to_string().trim_start_matches("sha256:") } }],
        "predicateType": predicate_type,
        "predicate": predicate
    });
    serde_json::to_vec(&json!({
        "mediaType": BUNDLE,
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": STANDARD.encode(serde_json::to_vec(&statement).expect("a statement")),
            "signatures": []
        }
    }))
    .expect("a bundle")
}

fn manifest(
    artifact_type: Option<&str>,
    layer: (&str, &Digest),
    subject: Option<&Digest>,
) -> Vec<u8> {
    let mut manifest = json!({
        "schemaVersion": 2,
        "mediaType": IMAGE_MANIFEST,
        "config": { "mediaType": "application/vnd.oci.empty.v1+json",
                    "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
                    "size": 2 },
        "layers": [{ "mediaType": layer.0, "digest": layer.1.to_string(), "size": 1 }],
    });
    if let Some(artifact_type) = artifact_type {
        manifest["artifactType"] = Value::from(artifact_type);
    }
    if let Some(subject) = subject {
        manifest["subject"] =
            json!({ "mediaType": IMAGE_MANIFEST, "digest": subject.to_string(), "size": 1 });
    }
    serde_json::to_vec(&manifest).expect("a JSON manifest")
}

fn attested() -> Attested {
    attested_by(provenance_bundle)
}

fn attested_by(bundle_about: fn(&Digest) -> Vec<u8>) -> Attested {
    let store = MemoryStore::default();
    let layer = store.hold(b"a layer".to_vec());
    let image = store.hold(manifest(
        None,
        ("application/vnd.oci.image.layer.v1.tar", &layer),
        None,
    ));
    let bundle = store.hold(bundle_about(&image));
    let attestation = store.hold(manifest(Some(BUNDLE), (BUNDLE, &bundle), Some(&image)));
    Attested {
        store: Arc::new(store),
        image,
        attestation,
    }
}

async fn deliver(attested: &Attested, pool: &PgPool, digest: &Digest) {
    deliver_as(attested, pool, digest, IMAGE_MANIFEST).await;
}

async fn deliver_as(attested: &Attested, pool: &PgPool, digest: &Digest, media_type: &str) {
    handled(attested, pool, digest, media_type, Held::Somewhere)
        .await
        .expect("the delivery is handled");
}

/// Handles `artefact.ingested` for `digest`, with `held` answering which repositories hold it.
async fn handled(
    attested: &Attested,
    pool: &PgPool,
    digest: &Digest,
    media_type: &str,
    held: Held,
) -> Result<(), vauban_outbox::Failure> {
    let ingested = serde_json::to_value(ArtefactIngested {
        repository: "library/app".to_owned(),
        digest: digest.to_string(),
        media_type: media_type.to_owned(),
        pushed_by: None,
        is_pulled_through: false,
        held_as: None,
    })
    .expect("a serialisable event");
    ArtefactIngestedHandler::new(
        StoredAttestations::new(attested.store.clone(), Untagged),
        PostgresProvenance::new(pool.clone()),
        SigstoreSignatures::new(
            TrustRoot::from_json(SIGSTORE_PUBLIC_ROOT).expect("the root parses"),
        ),
        held,
    )
    .handle(&ingested)
    .await
}

/// An image as a repository nobody declared a trust policy for holds it.
fn held(image: &Digest) -> HeldUnder {
    HeldUnder {
        artefact: image.to_string(),
        authority: uuid::Uuid::now_v7(),
    }
}

fn provenance(pool: &PgPool) -> PostgresProvenance {
    PostgresProvenance::new(pool.clone())
}

async fn revision(pool: &PgPool, image: &Digest) -> i64 {
    provenance(pool)
        .revision(&image.to_string())
        .await
        .expect("the read model is readable")
}

#[tokio::test]
async fn a_pushed_provenance_is_kept_as_the_builder_and_the_source_its_image_claims() {
    let pool = pool().await;
    let attested = attested();

    deliver(&attested, &pool, &attested.attestation).await;

    let claims = provenance(&pool)
        .claimed(&attested.image.to_string())
        .await
        .expect("the read model is readable");
    assert_eq!(
        claims
            .iter()
            .map(|claim| (claim.builder.as_str(), claim.source.as_str()))
            .collect::<Vec<_>>(),
        vec![(BUILDER, SOURCE)]
    );
}

#[tokio::test]
async fn a_kept_provenance_names_the_attestation_it_was_read_from() {
    let pool = pool().await;
    let attested = attested();

    deliver(&attested, &pool, &attested.attestation).await;

    let claims = provenance(&pool)
        .claimed(&attested.image.to_string())
        .await
        .expect("the read model is readable");
    assert_eq!(
        claims[0].attestation_digest,
        attested.attestation.to_string()
    );
}

#[tokio::test]
async fn keeping_a_provenance_moves_the_image_s_revision() {
    let pool = pool().await;
    let attested = attested();

    deliver(&attested, &pool, &attested.attestation).await;

    assert!(revision(&pool, &attested.image).await > 0);
}

#[tokio::test]
async fn an_image_with_no_provenance_has_no_revision() {
    let pool = pool().await;
    let attested = attested();

    deliver(&attested, &pool, &attested.image).await;

    assert_eq!(revision(&pool, &attested.image).await, 0);
}

/// How often a change of the image's provenance was announced.
async fn announced(pool: &PgPool, image: &Digest) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM outbox WHERE topic = $1 AND payload->>'artefact' = $2")
        .bind(PROVENANCE_CHANGED)
        .bind(image.to_string())
        .fetch_one(pool)
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn a_kept_provenance_announces_that_its_image_s_provenance_changed() {
    let pool = pool().await;
    let attested = attested();

    deliver(&attested, &pool, &attested.attestation).await;

    assert_eq!(announced(&pool, &attested.image).await, 1);
}

#[tokio::test]
async fn a_kept_provenance_announces_the_revision_it_moved_to() {
    let pool = pool().await;
    let attested = attested();

    deliver(&attested, &pool, &attested.attestation).await;

    assert_eq!(
        announced_revision(&pool, &attested.image).await,
        revision(&pool, &attested.image).await
    );
}

/// The revision the change of the image's provenance was announced with.
async fn announced_revision(pool: &PgPool, image: &Digest) -> i64 {
    sqlx::query_scalar(
        "SELECT (payload->>'revision')::bigint FROM outbox
          WHERE topic = $1 AND payload->>'artefact' = $2",
    )
    .bind(PROVENANCE_CHANGED)
    .bind(image.to_string())
    .fetch_one(pool)
    .await
    .expect("the change is announced with its revision")
}

#[tokio::test]
async fn a_replayed_provenance_announces_no_further_change() {
    let pool = pool().await;
    let attested = attested();

    deliver(&attested, &pool, &attested.attestation).await;
    deliver(&attested, &pool, &attested.attestation).await;

    assert_eq!(announced(&pool, &attested.image).await, 1);
}

#[tokio::test]
async fn reads_each_image_s_revision_in_the_order_asked() {
    let pool = pool().await;
    let (with, without) = (attested(), attested());
    deliver(&with, &pool, &with.attestation).await;

    let revisions = provenance(&pool)
        .provenance_revisions(&[held(&without.image), held(&with.image)])
        .await
        .expect("the read model is readable");

    assert_eq!(revisions, [0, revision(&pool, &with.image).await]);
}

fn provenance_bundle_padded_past_the_bound(image: &Digest) -> Vec<u8> {
    let mut bundle = provenance_bundle(image);
    bundle.resize(
        StoredAttestations::<MemoryStore, Untagged>::BUNDLE_SIZE_BOUND + 1,
        b' ',
    );
    bundle
}

#[tokio::test]
async fn a_bundle_larger_than_any_sigstore_bundle_is_kept_unread() {
    let pool = pool().await;
    let attested = attested_by(provenance_bundle_padded_past_the_bound);

    deliver(&attested, &pool, &attested.attestation).await;

    assert_eq!(revision(&pool, &attested.image).await, 0);
}

#[tokio::test]
async fn a_replayed_provenance_changes_nothing() {
    let pool = pool().await;
    let attested = attested();
    deliver(&attested, &pool, &attested.attestation).await;
    let kept = (
        provenance(&pool)
            .claimed(&attested.image.to_string())
            .await
            .expect("the read model is readable"),
        revision(&pool, &attested.image).await,
    );

    deliver(&attested, &pool, &attested.attestation).await;

    assert_eq!(
        (
            provenance(&pool)
                .claimed(&attested.image.to_string())
                .await
                .expect("the read model is readable"),
            revision(&pool, &attested.image).await,
        ),
        kept
    );
}

#[tokio::test]
async fn an_npm_tarball_ingested_keeps_no_provenance() {
    let pool = pool().await;
    let attested = attested();
    let tarball = attested.store.hold(b"not a manifest at all".to_vec());

    deliver_as(&attested, &pool, &tarball, NPM_TARBALL).await;

    assert_eq!(revision(&pool, &tarball).await, 0);
}

async fn levels(pool: &PgPool, image: &Digest) -> Vec<ClaimedLevels> {
    provenance(pool)
        .claimed_levels(&image.to_string())
        .await
        .expect("the read model is readable")
}

#[tokio::test]
async fn a_pushed_verification_summary_is_kept_as_the_levels_it_claims_and_who_issued_it() {
    let pool = pool().await;
    let attested = attested_by(summary_bundle);

    deliver(&attested, &pool, &attested.attestation).await;

    assert_eq!(
        levels(&pool, &attested.image).await,
        [ClaimedLevels {
            attestation_digest: attested.attestation.to_string(),
            verifier: VERIFIER.to_owned(),
            levels: vec![LEVEL.to_owned()],
        }]
    );
}

#[tokio::test]
async fn keeping_the_levels_claimed_moves_the_image_s_revision() {
    let pool = pool().await;
    let attested = attested_by(summary_bundle);

    deliver(&attested, &pool, &attested.attestation).await;

    assert!(revision(&pool, &attested.image).await > 0);
}

#[tokio::test]
async fn a_replayed_verification_summary_changes_nothing() {
    let pool = pool().await;
    let attested = attested_by(summary_bundle);
    deliver(&attested, &pool, &attested.attestation).await;
    let kept = (
        levels(&pool, &attested.image).await,
        revision(&pool, &attested.image).await,
    );

    deliver(&attested, &pool, &attested.attestation).await;

    assert_eq!(
        (
            levels(&pool, &attested.image).await,
            revision(&pool, &attested.image).await,
        ),
        kept
    );
}

#[tokio::test]
async fn a_pushed_provenance_claims_no_level() {
    let pool = pool().await;
    let attested = attested();

    deliver(&attested, &pool, &attested.attestation).await;

    assert_eq!(levels(&pool, &attested.image).await, []);
}

#[tokio::test]
async fn an_attestation_no_repository_holds_any_longer_whose_manifest_is_gone_is_handled() {
    let pool = pool().await;
    let attested = attested();
    let gone = MemoryStore::default().hold(b"an attestation the store lost".to_vec());

    let handled = handled(&attested, &pool, &gone, IMAGE_MANIFEST, Held::Nowhere).await;

    assert!(handled.is_ok());
}

#[tokio::test]
async fn a_held_attestation_whose_manifest_is_gone_fails_the_delivery() {
    let pool = pool().await;
    let attested = attested();
    let gone = MemoryStore::default().hold(b"an attestation the store lost".to_vec());

    let handled = handled(&attested, &pool, &gone, IMAGE_MANIFEST, Held::Somewhere).await;

    assert!(handled.is_err());
}
