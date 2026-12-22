//! Each repository's trust policy in PostgreSQL, one version after another.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_provenance::application::port::{TrustPolicies, TrustPoliciesError};
use vauban_provenance::contract::REPOSITORY_TRUST_CHANGED;
use vauban_provenance::domain::{Signer, TrustPolicy};
use vauban_provenance::infrastructure::PostgresTrustPolicies;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const NAME: &str = "team/app";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn trust_policies() -> PostgresTrustPolicies {
    PostgresTrustPolicies::new(pool().await)
}

/// How often the repository named `repository` was said to trust anew.
async fn said_to_trust_anew(repository: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM outbox WHERE topic = $1 AND payload = $2")
        .bind(REPOSITORY_TRUST_CHANGED)
        .bind(serde_json::json!({ "repository": repository }))
        .fetch_one(&pool().await)
        .await
        .expect("the outbox is readable")
}

fn declared(repository: Uuid, version: i64, identity: &str) -> TrustPolicy {
    TrustPolicy {
        repository,
        version,
        signers: vec![Signer {
            identity: identity.to_owned(),
            issuer: "https://token.actions.githubusercontent.com".to_owned(),
        }],
        keys: vec!["a key as declared".to_owned()],
    }
}

#[tokio::test]
async fn a_repository_that_declared_none_reads_as_trusting_nobody() {
    let repository = Uuid::now_v7();

    let current = trust_policies().await.current(repository).await;

    assert_eq!(current.unwrap(), TrustPolicy::none(repository));
}

#[tokio::test]
async fn reads_the_last_declaration_kept_as_the_policy_in_force() {
    let (policies, repository) = (trust_policies().await, Uuid::now_v7());
    policies
        .keep(&declared(repository, 1, "first"), NAME)
        .await
        .unwrap();
    policies
        .keep(&declared(repository, 2, "second"), NAME)
        .await
        .unwrap();

    let current = policies.current(repository).await;

    assert_eq!(current.unwrap(), declared(repository, 2, "second"));
}

#[tokio::test]
async fn refuses_to_keep_a_version_another_declaration_took_meanwhile() {
    let (policies, repository) = (trust_policies().await, Uuid::now_v7());
    policies
        .keep(&declared(repository, 1, "first"), NAME)
        .await
        .unwrap();

    let kept = policies
        .keep(&declared(repository, 1, "meanwhile"), NAME)
        .await;

    assert!(matches!(kept, Err(TrustPoliciesError::Superseded)));
}

#[tokio::test]
async fn refuses_to_keep_a_version_that_does_not_follow_the_one_in_force() {
    let (policies, repository) = (trust_policies().await, Uuid::now_v7());

    let kept = policies
        .keep(&declared(repository, 2, "skipping"), NAME)
        .await;

    assert!(matches!(kept, Err(TrustPoliciesError::Superseded)));
}

#[tokio::test]
async fn keeping_a_declaration_says_the_repository_trusts_anew() {
    let (policies, repository) = (trust_policies().await, Uuid::now_v7());
    let name = format!("team/{}", repository.simple());

    policies
        .keep(&declared(repository, 1, "first"), &name)
        .await
        .unwrap();

    assert_eq!(said_to_trust_anew(&name).await, 1);
}

#[tokio::test]
async fn a_declaration_superseded_meanwhile_says_nothing() {
    let (policies, repository) = (trust_policies().await, Uuid::now_v7());
    let name = format!("team/{}", repository.simple());

    let kept = policies
        .keep(&declared(repository, 2, "skipping"), &name)
        .await;

    assert!(kept.is_err());
    assert_eq!(said_to_trust_anew(&name).await, 0);
}
