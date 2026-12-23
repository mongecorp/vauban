//! A signature made with a key is checked against each key a trust in force declares, and what
//! that came to is kept once per signature and key: at its push, and once a key is declared later.

use crate::signatures_pushed::{deliver_under, pool, signed};
use crate::support::{MemoryStore, Untagged};
use crate::tag_signatures_pushed::{self, KEYED, SIGNED_IMAGE, released, signature_of};

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rcgen::PublicKeyData as _;
use sqlx::PgPool;
use uuid::Uuid;
use vauban_provenance::application::check_with_keys;
use vauban_provenance::application::port::{KeyCheckPages, RecordsError, TrustPolicies};
use vauban_provenance::contract::{KeyCheckedUpTo, ProvenanceClaims};
use vauban_provenance::domain::{TrustPolicy, described};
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
async fn trusting(pool: &PgPool, keys: &[&str]) {
    let policy = TrustPolicy {
        repository: Uuid::now_v7(),
        version: 1,
        signers: Vec::new(),
        keys: keys.iter().map(|key| (*key).to_owned()).collect(),
    };
    PostgresTrustPolicies::new(pool.clone())
        .keep(&policy, "team/keyed")
        .await
        .expect("the trust is kept");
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
async fn a_key_declared_once_a_signature_was_kept_has_it_checked() {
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
    let pool = pool().await;
    let (store, _) = deliver_bundle(&pool, BUNDLED_IMAGE).await;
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
