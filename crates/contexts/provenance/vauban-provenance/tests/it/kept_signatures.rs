//! The signatures kept for an artefact in PostgreSQL, each with what checking it came to.

use sqlx::PgPool;
use time::macros::datetime;
use uuid::Uuid;
use vauban_provenance::application::port::{KeptCheck, KeptSignature, KeptSignatures};
use vauban_provenance::contract::{HeldUnder, VerifiedSignatures};
use vauban_provenance::domain::{Assurance, KeyChecks, SignatureRefusal, Signer};
use vauban_provenance::infrastructure::PostgresProvenance;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const RELEASE: &str =
    "https://github.com/example/app/.github/workflows/release.yml@refs/heads/main";
const GITHUB: &str = "https://token.actions.githubusercontent.com";
const KEY: &str = "sha256:921f1ae0c8e16057c4fd74ee4f55c678f5aece5f049b8ed4e6454e895f5a9577";
const OTHER_KEY: &str = "sha256:5b0f9a1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn a_digest() -> String {
    format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
}

async fn kept(pool: &PgPool, artefact: &str) -> Vec<KeptSignature> {
    PostgresProvenance::new(pool.clone())
        .kept_signatures(artefact)
        .await
        .expect("the signatures are readable")
}

#[tokio::test]
async fn reads_a_keyless_signature_with_who_signed_it_when_it_was_logged_and_its_proof() {
    let (pool, artefact, signature, bundle) = (pool().await, a_digest(), a_digest(), a_digest());
    sqlx::query(
        "INSERT INTO signature_fact
                (artefact_digest, signature_digest, bundle_digest, trusted_root, identity, issuer,
                 log_id, integrated_at, assurance)
         VALUES ($1, $2, $3, 'sha256:root', $4, $5, 'a log', '2026-12-01T08:59:30Z',
                 'signed-promise')",
    )
    .bind(&artefact)
    .bind(&signature)
    .bind(&bundle)
    .bind(RELEASE)
    .bind(GITHUB)
    .execute(&pool)
    .await
    .expect("a verified signature is kept");

    assert_eq!(
        kept(&pool, &artefact).await,
        vec![KeptSignature {
            signature_digest: signature,
            bundle_digest: bundle,
            check: KeptCheck::Verified {
                signer: Signer {
                    identity: RELEASE.to_owned(),
                    issuer: GITHUB.to_owned(),
                },
                logged_at: datetime!(2026-12-01 08:59:30 UTC),
                assurance: Assurance::SignedPromise,
            },
        }]
    );
}

#[tokio::test]
async fn reads_a_signature_made_with_a_key_with_each_key_it_was_checked_against_by_fingerprint() {
    let (pool, artefact, signature) = (pool().await, a_digest(), a_digest());
    sqlx::query(
        "INSERT INTO signature_fact
                (artefact_digest, signature_digest, bundle_digest, trusted_root, refusal)
         VALUES ($1, $2, $2, 'sha256:root', 'signed-with-a-key')",
    )
    .bind(&artefact)
    .bind(&signature)
    .execute(&pool)
    .await
    .expect("a signature made with a key is kept");
    sqlx::query(
        "INSERT INTO key_signature_fact
                (artefact_digest, signature_digest, key_fingerprint, is_verified)
         VALUES ($1, $2, $3, true), ($1, $2, $4, false)",
    )
    .bind(&artefact)
    .bind(&signature)
    .bind(KEY)
    .bind(OTHER_KEY)
    .execute(&pool)
    .await
    .expect("its key checks are kept");

    let checks = KeyChecks(vec![(OTHER_KEY.to_owned(), false), (KEY.to_owned(), true)]);
    assert_eq!(
        kept(&pool, &artefact).await[0].check,
        KeptCheck::WithKey(checks)
    );
}

#[tokio::test]
async fn reads_why_a_refused_signature_does_not_verify() {
    let (pool, artefact) = (pool().await, a_digest());
    sqlx::query(
        "INSERT INTO signature_fact
                (artefact_digest, signature_digest, bundle_digest, trusted_root, refusal, detail)
         VALUES ($1, $2, $2, 'sha256:root', 'over-another-artefact', 'sha256:aa, sha256:bb')",
    )
    .bind(&artefact)
    .bind(a_digest())
    .execute(&pool)
    .await
    .expect("a refused signature is kept");

    let subjects = vec!["sha256:aa".to_owned(), "sha256:bb".to_owned()];
    assert_eq!(
        kept(&pool, &artefact).await[0].check,
        KeptCheck::Refused(SignatureRefusal::OverAnotherArtefact(subjects))
    );
}

const ECDSA_KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJ0zV17pJY5lcrJjyWiPoGSBezCXX\n9NKV7UKHQjmSIIZk5UiVQtfrNu7xwUzjchFJsdPIttTevj4Rl8mmtquRLg==\n-----END PUBLIC KEY-----\n";

async fn signed_keyless(pool: &PgPool, artefact: &str) {
    sqlx::query(
        "INSERT INTO signature_fact
                (artefact_digest, signature_digest, bundle_digest, trusted_root, identity, issuer,
                 log_id, integrated_at)
         VALUES ($1, $2, $2, 'sha256:root', $3, $4, 'a log', now())",
    )
    .bind(artefact)
    .bind(a_digest())
    .bind(RELEASE)
    .bind(GITHUB)
    .execute(pool)
    .await
    .expect("a verified signature is kept");
}

async fn signed_with(pool: &PgPool, artefact: &str, fingerprint: &str, is_verified: bool) {
    let signature = a_digest();
    sqlx::query(
        "INSERT INTO signature_fact
                (artefact_digest, signature_digest, bundle_digest, trusted_root, refusal)
         VALUES ($1, $2, $2, 'sha256:root', 'signed-with-a-key')",
    )
    .bind(artefact)
    .bind(&signature)
    .execute(pool)
    .await
    .expect("a signature made with a key is kept");
    sqlx::query(
        "INSERT INTO key_signature_fact
                (artefact_digest, signature_digest, key_fingerprint, is_verified)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(artefact)
    .bind(&signature)
    .bind(fingerprint)
    .bind(is_verified)
    .execute(pool)
    .await
    .expect("its key check is kept");
}

async fn trusting_the_key(pool: &PgPool, repository: Uuid) {
    sqlx::query(
        "INSERT INTO trust_policy (repository, version, signers, keys) VALUES ($1, 1, '[]', $2)",
    )
    .bind(repository)
    .bind(vec![ECDSA_KEY])
    .execute(pool)
    .await
    .expect("a trust is kept");
}

async fn verified(pool: &PgPool, artefact: &str, authority: Uuid) -> bool {
    let held = [HeldUnder {
        artefact: artefact.to_owned(),
        authority,
    }];
    PostgresProvenance::new(pool.clone())
        .verified_among(&held)
        .await
        .expect("the signatures are readable")
        == [true]
}

#[tokio::test]
async fn a_keyless_signature_that_verifies_counts_whoever_signed_it() {
    let (pool, artefact) = (pool().await, a_digest());
    signed_keyless(&pool, &artefact).await;

    assert!(verified(&pool, &artefact, Uuid::now_v7()).await);
}

#[tokio::test]
async fn a_signature_made_with_a_key_the_repository_trusts_counts() {
    let (pool, artefact, repository) = (pool().await, a_digest(), Uuid::now_v7());
    signed_with(&pool, &artefact, KEY, true).await;
    trusting_the_key(&pool, repository).await;

    assert!(verified(&pool, &artefact, repository).await);
}

#[tokio::test]
async fn a_signature_made_with_a_key_only_another_repository_trusts_does_not_count() {
    let (pool, artefact, trusting) = (pool().await, a_digest(), Uuid::now_v7());
    signed_with(&pool, &artefact, KEY, true).await;
    trusting_the_key(&pool, trusting).await;

    assert!(!verified(&pool, &artefact, Uuid::now_v7()).await);
}

#[tokio::test]
async fn a_signature_that_does_not_verify_does_not_count() {
    let (pool, artefact, repository) = (pool().await, a_digest(), Uuid::now_v7());
    signed_with(&pool, &artefact, KEY, false).await;
    trusting_the_key(&pool, repository).await;

    assert!(!verified(&pool, &artefact, repository).await);
}
