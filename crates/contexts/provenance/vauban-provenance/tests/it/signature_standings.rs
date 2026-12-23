//! How an artefact's verified signatures stand under the trust its holding repository declared.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_provenance::application::port::{KeptSignatureStandings, TrustPolicies};
use vauban_provenance::contract::{HeldUnder, SignatureShortfall, SignatureStanding};
use vauban_provenance::domain::{Signer, TrustDeclaration, TrustPolicy, TrustedWorkflow};
use vauban_provenance::infrastructure::{PostgresProvenance, PostgresTrustPolicies};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const RELEASE: &str =
    "https://github.com/example/app/.github/workflows/release.yml@refs/heads/main";
const GITHUB: &str = "https://token.actions.githubusercontent.com";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn an_artefact() -> String {
    format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
}

fn release() -> Signer {
    Signer {
        identity: RELEASE.to_owned(),
        issuer: GITHUB.to_owned(),
    }
}

async fn signed_by(pool: &PgPool, artefact: &str, signer: &Signer) {
    sqlx::query(
        "INSERT INTO signature_fact
                (artefact_digest, signature_digest, bundle_digest, trusted_root, identity, issuer,
                 log_id, integrated_at)
         VALUES ($1, $2, $2, 'sha256:root', $3, $4, 'a log', now())",
    )
    .bind(artefact)
    .bind(an_artefact())
    .bind(&signer.identity)
    .bind(&signer.issuer)
    .execute(pool)
    .await
    .expect("a verified signature is kept");
}

async fn signed_on_the_log_s_promise_by(pool: &PgPool, artefact: &str, signer: &Signer) {
    sqlx::query(
        "INSERT INTO signature_fact
                (artefact_digest, signature_digest, bundle_digest, trusted_root, identity, issuer,
                 log_id, integrated_at, assurance)
         VALUES ($1, $2, $2, 'sha256:root', $3, $4, 'a log', now(), 'signed-promise')",
    )
    .bind(artefact)
    .bind(an_artefact())
    .bind(&signer.identity)
    .bind(&signer.issuer)
    .execute(pool)
    .await
    .expect("a verified signature is kept");
}

async fn refused_signature_of(pool: &PgPool, artefact: &str) {
    sqlx::query(
        "INSERT INTO signature_fact
                (artefact_digest, signature_digest, bundle_digest, trusted_root, refusal)
         VALUES ($1, $2, $2, 'sha256:root', 'not-in-the-log')",
    )
    .bind(artefact)
    .bind(an_artefact())
    .execute(pool)
    .await
    .expect("a refused signature is kept");
}

async fn trusting(pool: &PgPool, repository: Uuid, signers: Vec<Signer>) {
    let policies = PostgresTrustPolicies::new(pool.clone());
    let current = policies
        .current(repository)
        .await
        .expect("a readable policy");
    let declared = current
        .declared(TrustDeclaration {
            signers,
            workflows: Vec::new(),
            keys: Vec::new(),
            algorithms: None,
        })
        .expect("a trustworthy declaration");
    policies
        .keep(&declared, "team/app")
        .await
        .expect("the policy is kept");
}

async fn standing(pool: &PgPool, artefact: &str, authority: Uuid) -> SignatureStanding {
    PostgresProvenance::new(pool.clone())
        .kept_standing(&HeldUnder {
            artefact: artefact.to_owned(),
            authority,
        })
        .await
        .expect("the signatures are readable")
}

#[tokio::test]
async fn an_artefact_signed_by_whom_its_repository_trusts_stands_trusted_by_that_signer() {
    let pool = pool().await;
    let (artefact, repository) = (an_artefact(), Uuid::now_v7());
    signed_by(&pool, &artefact, &release()).await;
    trusting(&pool, repository, vec![release()]).await;

    assert_eq!(
        standing(&pool, &artefact, repository).await,
        SignatureStanding::Trusted {
            identity: RELEASE.to_owned(),
            issuer: GITHUB.to_owned(),
            is_promised_only: false,
        }
    );
}

#[tokio::test]
async fn an_artefact_a_trusted_workflow_signed_for_a_version_stands_trusted_by_that_run() {
    let pool = pool().await;
    let (artefact, repository) = (an_artefact(), Uuid::now_v7());
    let workflow = "https://github.com/acme/app/.github/workflows/release.yml";
    let run = Signer {
        identity: format!("{workflow}@refs/tags/v1.4.0"),
        issuer: GITHUB.to_owned(),
    };
    signed_by(&pool, &artefact, &run).await;
    let declared = TrustPolicy::none(repository).declared(TrustDeclaration {
        signers: Vec::new(),
        workflows: vec![TrustedWorkflow {
            workflow: workflow.to_owned(),
            issuer: GITHUB.to_owned(),
        }],
        keys: Vec::new(),
        algorithms: None,
    });
    PostgresTrustPolicies::new(pool.clone())
        .keep(&declared.expect("a trustworthy declaration"), "team/app")
        .await
        .expect("the policy is kept");

    assert_eq!(
        standing(&pool, &artefact, repository).await,
        SignatureStanding::Trusted {
            identity: run.identity,
            issuer: run.issuer,
            is_promised_only: false,
        }
    );
}

#[tokio::test]
async fn an_artefact_whose_every_signature_was_refused_stands_unsigned() {
    let pool = pool().await;
    let (artefact, repository) = (an_artefact(), Uuid::now_v7());
    refused_signature_of(&pool, &artefact).await;
    trusting(&pool, repository, vec![release()]).await;

    assert_eq!(
        standing(&pool, &artefact, repository).await,
        SignatureStanding::Untrusted(SignatureShortfall::Unsigned)
    );
}

#[tokio::test]
async fn an_artefact_signed_by_whom_another_repository_trusts_stands_signed_by_untrusted() {
    let pool = pool().await;
    let (artefact, trusting_repository) = (an_artefact(), Uuid::now_v7());
    signed_by(&pool, &artefact, &release()).await;
    trusting(&pool, trusting_repository, vec![release()]).await;

    assert_eq!(
        standing(&pool, &artefact, Uuid::now_v7()).await,
        SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
            identity: RELEASE.to_owned(),
            issuer: Some(GITHUB.to_owned()),
        })
    );
}

#[tokio::test]
async fn an_artefact_stands_under_the_trust_its_repository_declared_last() {
    let pool = pool().await;
    let (artefact, repository) = (an_artefact(), Uuid::now_v7());
    signed_by(&pool, &artefact, &release()).await;
    trusting(&pool, repository, vec![release()]).await;
    trusting(&pool, repository, Vec::new()).await;

    assert_eq!(
        standing(&pool, &artefact, repository).await,
        SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
            identity: RELEASE.to_owned(),
            issuer: Some(GITHUB.to_owned()),
        })
    );
}

#[tokio::test]
async fn an_artefact_its_trusted_signer_signed_on_the_log_s_promise_alone_stands_promised_only() {
    let pool = pool().await;
    let (artefact, repository) = (an_artefact(), Uuid::now_v7());
    signed_on_the_log_s_promise_by(&pool, &artefact, &release()).await;
    trusting(&pool, repository, vec![release()]).await;

    assert_eq!(
        standing(&pool, &artefact, repository).await,
        SignatureStanding::Trusted {
            identity: RELEASE.to_owned(),
            issuer: GITHUB.to_owned(),
            is_promised_only: true,
        }
    );
}

/// A trust kept with keys no signature can be verified with, as the rewrite leaves it: each key's
/// place, with nothing of its text.
async fn trusting_only_unreadable_keys(pool: &PgPool, repository: Uuid) {
    sqlx::query(
        "INSERT INTO trust_policy (repository, version, signers, keys)
         VALUES ($1, 1, '[]', ARRAY['', ''])",
    )
    .bind(repository)
    .execute(pool)
    .await
    .expect("a trust is kept");
}

async fn signed_with_a_key(pool: &PgPool, artefact: &str) {
    sqlx::query(
        "INSERT INTO signature_fact
                (artefact_digest, signature_digest, bundle_digest, trusted_root, refusal)
         VALUES ($1, $2, $2, 'sha256:root', 'signed-with-a-key')",
    )
    .bind(artefact)
    .bind(an_artefact())
    .execute(pool)
    .await
    .expect("a signature made with a key is kept");
}

#[tokio::test]
async fn a_trust_whose_every_key_is_unreadable_trusts_no_signature_made_with_a_key() {
    let pool = pool().await;
    let (artefact, repository) = (an_artefact(), Uuid::now_v7());
    signed_with_a_key(&pool, &artefact).await;
    trusting_only_unreadable_keys(&pool, repository).await;

    assert_eq!(
        standing(&pool, &artefact, repository).await,
        SignatureStanding::Untrusted(SignatureShortfall::SignedWithUntrustedKey)
    );
}

#[tokio::test]
async fn under_a_trust_whose_every_key_is_unreadable_an_unsigned_artefact_stands_unsigned() {
    let pool = pool().await;
    let (artefact, repository) = (an_artefact(), Uuid::now_v7());
    trusting_only_unreadable_keys(&pool, repository).await;

    assert_eq!(
        standing(&pool, &artefact, repository).await,
        SignatureStanding::Untrusted(SignatureShortfall::Unsigned)
    );
}

#[tokio::test]
async fn a_trust_whose_every_key_is_unreadable_keeps_its_version() {
    let pool = pool().await;
    let repository = Uuid::now_v7();
    trusting_only_unreadable_keys(&pool, repository).await;

    let current = PostgresTrustPolicies::new(pool.clone())
        .current(repository)
        .await
        .expect("a readable policy");

    assert_eq!(current.version, 1);
}
