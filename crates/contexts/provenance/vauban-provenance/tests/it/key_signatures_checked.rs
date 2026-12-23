//! A signature made with a key is checked against each key a trust in force declares, and what
//! that came to is kept once per signature and key: at its push, and once a key is declared later.

use crate::signatures_pushed::{another_image, deliver_under, pool, signed};
use crate::support::{MemoryStore, Untagged};
use crate::tag_signatures_pushed::{self, KEYED, SIGNED_IMAGE, released, signature_of};

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rcgen::PublicKeyData as _;
use sqlx::PgPool;
use uuid::Uuid;
use vauban_provenance::application::check_with_keys;
use vauban_provenance::application::port::{
    AttestationError, KeptDocuments, KeptSignatureStandings, KeyCheck, KeyCheckPages,
    KeySignatures, RecordsError, SignatureCheck, SignatureRecords, TagSignature, TrustPolicies,
};
use vauban_provenance::contract::{
    HeldUnder, KeyCheckedUpTo, ProvenanceClaims, SignatureShortfall, SignatureStanding,
};
use vauban_provenance::domain::{Assurance, SignatureRefusal, TrustPolicy, described};
use vauban_provenance::infrastructure::{
    PostgresProvenance, PostgresTrustPolicies, SigstoreSignatures, StoredAttestations, TrustRoot,
};
use vauban_storage::contract::Digest;

const TRUSTED_ROOT: &[u8] = include_bytes!("../signatures/trusted_root.json");
const RELEASE_KEY: &str = include_str!("../signatures/cosign-release.pub");
const KEYED_BUNDLE: &[u8] = include_bytes!("../signatures/cosign3-keyed.sigstore.json");
const BUNDLE_KEY: &str = include_str!("../signatures/cosign3-keyed.pub");
const BUNDLED_IMAGE: &str =
    "sha256:7fa555fb8a3a271fef40686959029690d3d41b6a48c2d23106d69784d4aeb48c";
/// More signatures than any database these specs run against holds.
const EVERY_SIGNATURE: usize = 1_000_000;

/// A public key no other spec declares.
fn a_key_of_its_own() -> String {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a P-256 key pair");
    let encoded = STANDARD.encode(key.subject_public_key_info());
    format!("-----BEGIN PUBLIC KEY-----\n{encoded}\n-----END PUBLIC KEY-----\n")
}

fn fingerprint(key: &str) -> String {
    described(key).expect("a usable key").fingerprint
}

/// A repository of its own declares it trusts `keys`.
async fn trusting(pool: &PgPool, keys: &[&str]) -> Uuid {
    let repository = Uuid::now_v7();
    let policy = TrustPolicy {
        repository,
        version: 1,
        signers: Vec::new(),
        workflows: Vec::new(),
        keys: keys.iter().map(|key| (*key).to_owned()).collect(),
        algorithms: None,
    };
    PostgresTrustPolicies::new(pool.clone())
        .keep(&policy, "team/keyed")
        .await
        .expect("the trust is kept");
    repository
}

async fn standing(pool: &PgPool, artefact: &str, authority: Uuid) -> SignatureStanding {
    PostgresProvenance::new(pool.clone())
        .kept_standing(&HeldUnder {
            artefact: artefact.to_owned(),
            authority,
        })
        .await
        .expect("the standing is readable")
}

/// Whether the signature `signature` over `subject` was verified with `key`; none while it was
/// not checked against it.
async fn verified_with(pool: &PgPool, subject: &str, signature: &str, key: &str) -> Option<bool> {
    sqlx::query_scalar(
        "SELECT is_verified FROM key_signature_fact
          WHERE artefact_digest = $1 AND signature_digest = $2 AND key_fingerprint = $3",
    )
    .bind(subject)
    .bind(signature)
    .bind(fingerprint(key))
    .fetch_optional(pool)
    .await
    .expect("the facts are readable")
}

/// The algorithm of `key` as kept with the check of `signature` over `subject` against it.
async fn algorithm_of(pool: &PgPool, subject: &str, signature: &str, key: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT key_algorithm FROM key_signature_fact
          WHERE artefact_digest = $1 AND signature_digest = $2 AND key_fingerprint = $3",
    )
    .bind(subject)
    .bind(signature)
    .bind(fingerprint(key))
    .fetch_one(pool)
    .await
    .expect("the facts are readable")
}

async fn deliver_bundle(pool: &PgPool, subject: &str) -> (Arc<MemoryStore>, Digest) {
    let signed = signed(subject, KEYED_BUNDLE);
    deliver_under(&signed, pool, TRUSTED_ROOT).await;
    (signed.store, signed.signature)
}

/// The pages asked for after the first.
#[derive(Default)]
struct AskedPages(Mutex<Vec<KeyCheckedUpTo>>);

impl KeyCheckPages for AskedPages {
    async fn continue_after(&self, last: &KeyCheckedUpTo) -> Result<(), RecordsError> {
        self.0.lock().expect("unpoisoned").push(last.clone());
        Ok(())
    }
}

/// Held by each spec here for all it does: they sign one image with one key, and a signature one
/// spec keeps unchecked, or a key it declares, would leave another's check under way meanwhile.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn check_every_signature(pool: &PgPool, store: Arc<MemoryStore>) {
    check_with_keys(
        &PostgresProvenance::new(pool.clone()),
        &StoredAttestations::new(store, Untagged),
        &SigstoreSignatures::new(TrustRoot::from_json(TRUSTED_ROOT).expect("the root parses")),
        &AskedPages::default(),
        None,
        EVERY_SIGNATURE,
    )
    .await
    .expect("the signatures are checked");
}

#[tokio::test]
async fn a_signature_cosign_2_made_with_a_key_is_checked_at_its_push_against_each_key_in_force() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (pool, stranger) = (pool().await, a_key_of_its_own());
    trusting(&pool, &[RELEASE_KEY, &stranger]).await;

    tag_signatures_pushed::deliver(&released().await, &pool).await;

    let signature = signature_of(KEYED);
    assert_eq!(
        (
            verified_with(&pool, SIGNED_IMAGE, &signature, RELEASE_KEY).await,
            verified_with(&pool, SIGNED_IMAGE, &signature, &stranger).await,
        ),
        (Some(true), Some(false))
    );
}

#[tokio::test]
async fn a_bundle_cosign_3_made_with_a_key_is_checked_at_its_push_against_each_key_in_force() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (pool, stranger) = (pool().await, a_key_of_its_own());
    trusting(&pool, &[BUNDLE_KEY, &stranger]).await;

    let (_, signature) = deliver_bundle(&pool, BUNDLED_IMAGE).await;

    let signature = signature.to_string();
    assert_eq!(
        (
            verified_with(&pool, BUNDLED_IMAGE, &signature, BUNDLE_KEY).await,
            verified_with(&pool, BUNDLED_IMAGE, &signature, &stranger).await,
        ),
        (Some(true), Some(false))
    );
}

#[tokio::test]
async fn a_signature_made_with_a_key_is_kept_with_that_key_s_algorithm() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    trusting(&pool, &[BUNDLE_KEY]).await;

    let (_, signature) = deliver_bundle(&pool, BUNDLED_IMAGE).await;

    assert_eq!(
        algorithm_of(&pool, BUNDLED_IMAGE, &signature.to_string(), BUNDLE_KEY).await,
        Some("ecdsa-p256".to_owned())
    );
}

#[tokio::test]
async fn a_check_kept_before_takes_its_key_s_algorithm_when_read_again_and_is_not_judged_anew() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let records = PostgresProvenance::new(pool.clone());
    let subject = another_image();
    let signature = image(&another_image());
    records
        .keep_signature(&image(&subject), &signature, &signature, &made_with_a_key())
        .await
        .expect("the signature is kept");
    let made_with = KeyCheck {
        key_fingerprint: fingerprint(BUNDLE_KEY),
        key_algorithm: "ecdsa-p256",
        is_verified: true,
    };
    let checks = [made_with];
    records
        .keep_key_checks(&image(&subject), &signature, &checks)
        .await
        .expect("the check is kept");
    sqlx::query("UPDATE key_signature_fact SET key_algorithm = NULL WHERE artefact_digest = $1")
        .bind(&subject)
        .execute(&pool)
        .await
        .expect("the check is as a release before this one kept it");
    let before = records.revision(&subject).await.expect("readable");

    records
        .keep_key_checks(&image(&subject), &signature, &checks)
        .await
        .expect("the check is kept again");

    assert_eq!(
        (
            algorithm_of(&pool, &subject, &signature.to_string(), BUNDLE_KEY).await,
            records.revision(&subject).await.expect("readable")
        ),
        (Some("ecdsa-p256".to_owned()), before)
    );
}

#[tokio::test]
async fn a_key_declared_once_a_signature_was_kept_has_it_checked() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (pool, key) = (pool().await, a_key_of_its_own());
    let (store, signature) = deliver_bundle(&pool, BUNDLED_IMAGE).await;
    trusting(&pool, &[&key]).await;

    check_every_signature(&pool, store).await;

    assert_eq!(
        verified_with(&pool, BUNDLED_IMAGE, &signature.to_string(), &key).await,
        Some(false)
    );
}

#[tokio::test]
async fn checking_a_signature_against_a_key_moves_its_artefact_s_revision() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (pool, key) = (pool().await, a_key_of_its_own());
    let records = PostgresProvenance::new(pool.clone());
    let (store, _) = deliver_bundle(&pool, BUNDLED_IMAGE).await;
    let before = records.revision(BUNDLED_IMAGE).await.expect("readable");
    trusting(&pool, &[&key]).await;

    check_every_signature(&pool, store).await;

    assert!(records.revision(BUNDLED_IMAGE).await.expect("readable") > before);
}

#[tokio::test]
async fn a_full_page_asks_for_the_next_after_its_last_signature() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let (store, _) = deliver_bundle(&pool, BUNDLED_IMAGE).await;
    trusting(&pool, &[&a_key_of_its_own()]).await;
    let asked = AskedPages::default();

    check_with_keys(
        &PostgresProvenance::new(pool.clone()),
        &StoredAttestations::new(store, Untagged),
        &SigstoreSignatures::new(TrustRoot::from_json(TRUSTED_ROOT).expect("the root parses")),
        &asked,
        None,
        1,
    )
    .await
    .expect("the signatures are checked");

    assert_eq!(asked.0.lock().expect("unpoisoned").len(), 1);
}

#[tokio::test]
async fn the_last_page_asks_for_none() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (pool, store) = (pool().await, Arc::new(MemoryStore::default()));
    let asked = AskedPages::default();

    check_with_keys(
        &PostgresProvenance::new(pool.clone()),
        &StoredAttestations::new(store, Untagged),
        &SigstoreSignatures::new(TrustRoot::from_json(TRUSTED_ROOT).expect("the root parses")),
        &asked,
        None,
        EVERY_SIGNATURE,
    )
    .await
    .expect("the signatures are checked");

    assert!(asked.0.lock().expect("unpoisoned").is_empty());
}

#[tokio::test]
async fn an_image_signed_with_a_key_its_repository_trusts_stands_trusted_by_that_key() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let repository = trusting(&pool, &[BUNDLE_KEY]).await;

    deliver_bundle(&pool, BUNDLED_IMAGE).await;

    assert_eq!(
        standing(&pool, BUNDLED_IMAGE, repository).await,
        SignatureStanding::TrustedKey {
            fingerprint: fingerprint(BUNDLE_KEY),
        }
    );
}

#[tokio::test]
async fn an_image_signed_only_with_keys_its_repository_does_not_trust_stands_so() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (pool, stranger) = (pool().await, a_key_of_its_own());
    let repository = trusting(&pool, &[&stranger]).await;
    let (store, _) = deliver_bundle(&pool, BUNDLED_IMAGE).await;

    check_every_signature(&pool, store).await;

    assert_eq!(
        standing(&pool, BUNDLED_IMAGE, repository).await,
        SignatureStanding::Untrusted(SignatureShortfall::SignedWithUntrustedKey)
    );
}

#[tokio::test]
async fn an_image_whose_signature_is_not_yet_checked_against_a_key_just_declared_stands_under_way()
{
    let _alone = ONE_AT_A_TIME.lock().await;
    let (pool, key) = (pool().await, a_key_of_its_own());
    deliver_bundle(&pool, BUNDLED_IMAGE).await;

    let repository = trusting(&pool, &[&key]).await;

    assert_eq!(
        standing(&pool, BUNDLED_IMAGE, repository).await,
        SignatureStanding::Untrusted(SignatureShortfall::CheckUnderWay)
    );
}

#[tokio::test]
async fn a_signature_whose_document_is_gone_is_checked_as_not_made_with_a_key_declared_since() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (pool, key) = (pool().await, a_key_of_its_own());
    let (_, signature) = deliver_bundle(&pool, BUNDLED_IMAGE).await;
    trusting(&pool, &[&key]).await;

    check_every_signature(&pool, Arc::new(MemoryStore::default())).await;

    assert_eq!(
        verified_with(&pool, BUNDLED_IMAGE, &signature.to_string(), &key).await,
        Some(false)
    );
}

/// The documents `inner` holds, but for `failing`, which cannot be read.
struct FailingOn<D> {
    failing: Digest,
    inner: D,
}

impl<D: KeptDocuments> KeptDocuments for FailingOn<D> {
    async fn bundle(&self, digest: &Digest) -> Result<Vec<u8>, AttestationError> {
        if digest == &self.failing {
            return Err(AttestationError::StoreUnavailable(
                "the store is down".into(),
            ));
        }
        self.inner.bundle(digest).await
    }

    async fn signature_under_tag(
        &self,
        image: &Digest,
        signature: &Digest,
        manifest: &Digest,
    ) -> Result<Option<TagSignature>, AttestationError> {
        self.inner
            .signature_under_tag(image, signature, manifest)
            .await
    }
}

#[tokio::test]
async fn a_document_that_cannot_be_read_holds_back_none_after_it() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (pool, key) = (pool().await, a_key_of_its_own());
    let (unreadable, readable) = (
        signed(BUNDLED_IMAGE, KEYED_BUNDLE),
        signed(BUNDLED_IMAGE, KEYED_BUNDLE),
    );
    deliver_under(&unreadable, &pool, TRUSTED_ROOT).await;
    deliver_under(&readable, &pool, TRUSTED_ROOT).await;
    trusting(&pool, &[&key]).await;

    let checked = check_with_keys(
        &PostgresProvenance::new(pool.clone()),
        &FailingOn {
            failing: unreadable.bundle.clone(),
            inner: StoredAttestations::new(readable.store.clone(), Untagged),
        },
        &SigstoreSignatures::new(TrustRoot::from_json(TRUSTED_ROOT).expect("the root parses")),
        &AskedPages::default(),
        None,
        EVERY_SIGNATURE,
    )
    .await;

    assert_eq!(
        (
            checked.is_err(),
            verified_with(
                &pool,
                BUNDLED_IMAGE,
                &unreadable.signature.to_string(),
                &key
            )
            .await,
            verified_with(&pool, BUNDLED_IMAGE, &readable.signature.to_string(), &key).await,
        ),
        (true, None, Some(false))
    );
}

#[tokio::test]
async fn a_signature_checked_without_its_document_is_trusted_once_pushed_again() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let records = PostgresProvenance::new(pool.clone());
    let pushed = signed(BUNDLED_IMAGE, KEYED_BUNDLE);
    records
        .keep_signature(
            &image(BUNDLED_IMAGE),
            &pushed.signature,
            &pushed.bundle,
            &made_with_a_key(),
        )
        .await
        .expect("the signature is kept");
    let not_made_with = KeyCheck {
        key_fingerprint: fingerprint(BUNDLE_KEY),
        key_algorithm: "ecdsa-p256",
        is_verified: false,
    };
    records
        .keep_key_checks(&image(BUNDLED_IMAGE), &pushed.signature, &[not_made_with])
        .await
        .expect("the check is kept");
    trusting(&pool, &[BUNDLE_KEY]).await;

    deliver_under(&pushed, &pool, TRUSTED_ROOT).await;

    assert_eq!(
        verified_with(
            &pool,
            BUNDLED_IMAGE,
            &pushed.signature.to_string(),
            BUNDLE_KEY
        )
        .await,
        Some(true)
    );
}

/// What checking a signature made with a key against a trusted root comes to.
fn made_with_a_key() -> SignatureCheck {
    SignatureCheck {
        trusted_root: "sha256:root".to_owned(),
        assurance: Assurance::InclusionProof,
        outcome: Err(SignatureRefusal::SignedWithAKey),
    }
}

fn image(digest: &str) -> Digest {
    digest.parse().expect("a digest")
}
