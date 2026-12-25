//! A cosign signature pushed as a referrer of an image is verified against the trusted root alone
//! and kept as a fact about that image: who signed it, or why it does not hold. Whom to trust is
//! policy's to decide.

use crate::own_sigstore::{CERTIFIED_FROM, OwnSigstore, digest_of};
use crate::support::{Held, MemoryStore, Untagged};

use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;
use vauban_outbox::Handler;
use vauban_provenance::application::port::{SignatureCheck, SignatureRecords};
use vauban_provenance::contract::ProvenanceClaims;
use vauban_provenance::domain::{Assurance, SignatureRefusal};
use vauban_provenance::infrastructure::{
    ArtefactIngestedHandler, PostgresProvenance, SigstoreSignatures, StoredAttestations, TrustRoot,
};
use vauban_registry::contract::ArtefactIngested;
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const IMAGE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
pub(crate) const BUNDLE: &[u8] = include_bytes!("../signatures/cosign-keyless.sigstore.json");
pub(crate) const TRUSTED_ROOT: &[u8] = include_bytes!("../signatures/trusted_root.json");
pub(crate) const SIGNED_IMAGE: &str =
    "sha256:c0a27beac000421ab241a3e6e5a26e2abf4a1b33b984303f32712903a120b9d5";
pub(crate) const COSIGN_RELEASE: &str = "keyless@projectsigstore.iam.gserviceaccount.com";
pub(crate) const GOOGLE: &str = "https://accounts.google.com";
const REKOR: &str = "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d";
const INTEGRATED_TIME: i64 = 1_796_309_699;
pub(crate) const TRUSTED_ROOT_DIGEST: &str =
    "sha256:6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66";

pub(crate) async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// A signature pushed as a referrer of `subject`, in a store of its own.
pub(crate) struct Signed {
    pub(crate) store: Arc<MemoryStore>,
    pub(crate) bundle: Digest,
    pub(crate) signature: Digest,
}

pub(crate) fn signed(subject: &str, bundle: &[u8]) -> Signed {
    let store = MemoryStore::default();
    let bundle = store.hold(bundle.to_vec());
    let signature = store.hold(
        serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": IMAGE_MANIFEST,
            "artifactType": BUNDLE_MEDIA_TYPE,
            "config": { "mediaType": "application/vnd.oci.empty.v1+json",
                        "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
                        "size": 2 },
            "layers": [{ "mediaType": BUNDLE_MEDIA_TYPE, "digest": bundle.to_string(), "size": 1 }],
            "subject": { "mediaType": IMAGE_MANIFEST, "digest": subject, "size": 1 },
        }))
        .expect("a JSON manifest"),
    );
    Signed {
        store: Arc::new(store),
        bundle,
        signature,
    }
}

/// A subject of its own, so that no other spec's signature is kept against it.
pub(crate) fn another_image() -> String {
    format!("sha256:{}", uuid::Uuid::now_v7().simple()).replace('-', "") + &"0".repeat(32)
}

async fn deliver(signed: &Signed, pool: &PgPool) {
    deliver_under(signed, pool, TRUSTED_ROOT).await;
}

/// Delivers the signature to a `work` that checks it against `trusted_root`.
pub(crate) async fn deliver_under(signed: &Signed, pool: &PgPool, trusted_root: &[u8]) {
    let ingested = serde_json::to_value(ArtefactIngested {
        repository: "library/app".to_owned(),
        digest: signed.signature.to_string(),
        media_type: IMAGE_MANIFEST.to_owned(),
        pushed_by: None,
        is_pulled_through: false,
        held_as: None,
    })
    .expect("a serialisable event");
    ArtefactIngestedHandler::new(
        StoredAttestations::new(signed.store.clone(), Untagged),
        PostgresProvenance::new(pool.clone()),
        SigstoreSignatures::new(TrustRoot::from_json(trusted_root).expect("the root parses")),
        Held::Somewhere,
    )
    .handle(&ingested)
    .await
    .expect("the delivery is handled");
}

/// What is kept of the signature `signature` over `subject`: its signer, or why it does not hold.
pub(crate) async fn kept(pool: &PgPool, subject: &str, signature: &Digest) -> Option<Value> {
    sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('identity', identity, 'issuer', issuer, 'refusal', refusal)
           FROM signature_fact WHERE artefact_digest = $1 AND signature_digest = $2",
    )
    .bind(subject)
    .bind(signature.to_string())
    .fetch_optional(pool)
    .await
    .expect("the facts are readable")
}

/// What the signature `signature` over `subject` was checked against.
pub(crate) async fn checked_against(
    pool: &PgPool,
    subject: &str,
    signature: &Digest,
) -> Option<Value> {
    sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('bundle', bundle_digest, 'log', log_id,
                                   'integrated_time', extract(epoch FROM integrated_at)::bigint,
                                   'trusted_root', trusted_root)
           FROM signature_fact WHERE artefact_digest = $1 AND signature_digest = $2",
    )
    .bind(subject)
    .bind(signature.to_string())
    .fetch_optional(pool)
    .await
    .expect("the facts are readable")
}

/// The algorithms the signature `signature` over `subject` is kept with.
pub(crate) async fn algorithms(pool: &PgPool, subject: &str, signature: &Digest) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object('key', key_algorithm, 'log', log_algorithm)
           FROM signature_fact WHERE artefact_digest = $1 AND signature_digest = $2",
    )
    .bind(subject)
    .bind(signature.to_string())
    .fetch_one(pool)
    .await
    .expect("the facts are readable")
}

/// Leaves the signatures over `subject` as a release before algorithms were kept did.
pub(crate) async fn forget_algorithms(pool: &PgPool, subject: &str) {
    sqlx::query(
        "UPDATE signature_fact SET key_algorithm = NULL, log_algorithm = NULL
          WHERE artefact_digest = $1",
    )
    .bind(subject)
    .execute(pool)
    .await
    .expect("the algorithms are forgotten");
}

async fn revision(pool: &PgPool, subject: &str) -> i64 {
    PostgresProvenance::new(pool.clone())
        .revision(subject)
        .await
        .expect("the read model is readable")
}

#[tokio::test]
async fn a_pushed_cosign_signature_is_kept_as_verified_with_its_signer() {
    let pool = pool().await;
    let signed = signed(SIGNED_IMAGE, BUNDLE);

    deliver(&signed, &pool).await;

    assert_eq!(
        kept(&pool, SIGNED_IMAGE, &signed.signature).await,
        Some(json!({ "identity": COSIGN_RELEASE, "issuer": GOOGLE, "refusal": null }))
    );
}

#[tokio::test]
async fn a_signature_over_another_image_is_kept_as_refused() {
    let pool = pool().await;
    let subject = another_image();
    let signed = signed(&subject, BUNDLE);

    deliver(&signed, &pool).await;

    assert_eq!(
        kept(&pool, &subject, &signed.signature).await,
        Some(json!({ "identity": null, "issuer": null, "refusal": "over-another-artefact" }))
    );
}

#[tokio::test]
async fn keeping_a_signature_moves_the_image_s_revision() {
    let pool = pool().await;
    let subject = another_image();
    let signed = signed(&subject, BUNDLE);

    deliver(&signed, &pool).await;

    assert_ne!(revision(&pool, &subject).await, 0);
}

#[tokio::test]
async fn a_replayed_signature_changes_nothing() {
    let pool = pool().await;
    let subject = another_image();
    let signed = signed(&subject, BUNDLE);
    deliver(&signed, &pool).await;
    let first = (
        kept(&pool, &subject, &signed.signature).await,
        revision(&pool, &subject).await,
    );

    deliver(&signed, &pool).await;

    assert_eq!(
        (
            kept(&pool, &subject, &signed.signature).await,
            revision(&pool, &subject).await
        ),
        first
    );
}

#[tokio::test]
async fn a_signature_cosign_made_is_kept_with_the_algorithms_of_its_key_and_of_the_log() {
    let pool = pool().await;
    let signed = signed(SIGNED_IMAGE, BUNDLE);

    deliver(&signed, &pool).await;

    assert_eq!(
        algorithms(&pool, SIGNED_IMAGE, &signed.signature).await,
        json!({ "key": "ecdsa-p256", "log": "ecdsa-p256" })
    );
}

/// A signature over an artefact of its own, its log signing on another curve than its key does.
fn logged_on_p384() -> (OwnSigstore, String, Signed) {
    let sigstore = OwnSigstore::logging_on_p384();
    let artefact = uuid::Uuid::now_v7().to_string();
    let bundle = sigstore.signed(artefact.as_bytes(), CERTIFIED_FROM + 3600);
    let subject = digest_of(artefact.as_bytes()).to_string();
    let signed = signed(&subject, &bundle);
    (sigstore, subject, signed)
}

#[tokio::test]
async fn a_signature_s_key_and_its_log_are_each_kept_with_their_own_algorithm() {
    let pool = pool().await;
    let (sigstore, subject, signed) = logged_on_p384();

    deliver_under(&signed, &pool, &sigstore.trusted_root()).await;

    assert_eq!(
        algorithms(&pool, &subject, &signed.signature).await,
        json!({ "key": "ecdsa-p256", "log": "ecdsa-p384" })
    );
}

#[tokio::test]
async fn a_signature_that_does_not_verify_is_kept_with_no_algorithm() {
    let pool = pool().await;
    let subject = another_image();
    let signed = signed(&subject, BUNDLE);

    deliver(&signed, &pool).await;

    assert_eq!(
        algorithms(&pool, &subject, &signed.signature).await,
        json!({ "key": null, "log": null })
    );
}

#[tokio::test]
async fn a_signature_kept_before_takes_its_algorithms_when_read_again_and_is_not_judged_anew() {
    let pool = pool().await;
    let (sigstore, subject, signed) = logged_on_p384();
    deliver_under(&signed, &pool, &sigstore.trusted_root()).await;
    forget_algorithms(&pool, &subject).await;
    let before = revision(&pool, &subject).await;

    deliver_under(&signed, &pool, &sigstore.trusted_root()).await;

    assert_eq!(
        (
            algorithms(&pool, &subject, &signed.signature).await,
            revision(&pool, &subject).await
        ),
        (json!({ "key": "ecdsa-p256", "log": "ecdsa-p384" }), before)
    );
}

#[tokio::test]
async fn a_bundle_that_is_no_signature_keeps_no_signature_fact() {
    let pool = pool().await;
    let subject = another_image();
    let signed = signed(&subject, br#"{"mediaType":"not a sigstore bundle"}"#);

    deliver(&signed, &pool).await;

    assert_eq!(kept(&pool, &subject, &signed.signature).await, None);
}

#[tokio::test]
async fn a_verified_signature_is_kept_with_the_log_entry_and_trusted_root_that_vouched() {
    let pool = pool().await;
    let signed = signed(SIGNED_IMAGE, BUNDLE);

    deliver(&signed, &pool).await;

    assert_eq!(
        checked_against(&pool, SIGNED_IMAGE, &signed.signature).await,
        Some(json!({
            "bundle": signed.bundle.to_string(),
            "log": REKOR,
            "integrated_time": INTEGRATED_TIME,
            "trusted_root": TRUSTED_ROOT_DIGEST,
        }))
    );
}

#[tokio::test]
async fn a_refused_signature_is_kept_with_the_trusted_root_it_was_refused_against() {
    let pool = pool().await;
    let subject = another_image();
    let signed = signed(&subject, BUNDLE);

    deliver(&signed, &pool).await;

    assert_eq!(
        checked_against(&pool, &subject, &signed.signature).await,
        Some(json!({
            "bundle": signed.bundle.to_string(),
            "log": null,
            "integrated_time": null,
            "trusted_root": TRUSTED_ROOT_DIGEST,
        }))
    );
}

/// Keeps a signature refused over `subject`, as a writer of its facts does.
async fn refused_signature_kept(pool: PgPool, subject: Digest) {
    let check = SignatureCheck {
        trusted_root: "sha256:root".to_owned(),
        assurance: Assurance::InclusionProof,
        outcome: Err(SignatureRefusal::NotInTheLog),
    };
    let signature: Digest = another_image().parse().expect("a well-formed digest");
    PostgresProvenance::new(pool)
        .keep_signature(&subject, &signature, &signature, &check)
        .await
        .expect("the signature is kept");
}

/// Waits until a writer waits on the lock `subject`'s revision is held under.
async fn a_writer_waits_on(pool: &PgPool) {
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
              WHERE wait_event_type = 'Lock' AND query LIKE '%INSERT INTO provenance_recorded%'",
        )
        .fetch_one(pool)
        .await
        .expect("the activity is readable");
        if waiting > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn an_image_s_revision_only_rises_however_its_writers_interleave() {
    let pool = pool().await;
    let subject: Digest = another_image().parse().expect("a well-formed digest");
    refused_signature_kept(pool.clone(), subject.clone()).await;
    let mut other_writer = pool.begin().await.expect("a transaction");
    sqlx::query("SELECT 1 FROM provenance_recorded WHERE artefact_digest = $1 FOR UPDATE")
        .bind(subject.to_string())
        .execute(&mut *other_writer)
        .await
        .expect("the revision is locked");
    let waiting = tokio::spawn(refused_signature_kept(pool.clone(), subject.clone()));
    a_writer_waits_on(&pool).await;
    let moved_meanwhile: i64 = sqlx::query_scalar(
        "UPDATE provenance_recorded SET revision = nextval('provenance_revision')
          WHERE artefact_digest = $1 RETURNING revision",
    )
    .bind(subject.to_string())
    .fetch_one(&mut *other_writer)
    .await
    .expect("the revision moves");
    other_writer.commit().await.expect("the move is kept");

    waiting.await.expect("the waiting writer finishes");

    assert!(revision(&pool, &subject.to_string()).await > moved_meanwhile);
}
