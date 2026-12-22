//! Each repository's trust policy in PostgreSQL, one version after another.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_provenance::application::port::{TrustPolicies, TrustPoliciesError};
use vauban_provenance::domain::{Signer, TrustPolicy};
use vauban_provenance::infrastructure::PostgresTrustPolicies;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn trust_policies() -> PostgresTrustPolicies {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    PostgresTrustPolicies::new(pool)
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
        .keep(&declared(repository, 1, "first"))
        .await
        .unwrap();
    policies
        .keep(&declared(repository, 2, "second"))
        .await
        .unwrap();

    let current = policies.current(repository).await;

    assert_eq!(current.unwrap(), declared(repository, 2, "second"));
}

#[tokio::test]
async fn refuses_to_keep_a_version_another_declaration_took_meanwhile() {
    let (policies, repository) = (trust_policies().await, Uuid::now_v7());
    policies
        .keep(&declared(repository, 1, "first"))
        .await
        .unwrap();

    let kept = policies.keep(&declared(repository, 1, "meanwhile")).await;

    assert!(matches!(kept, Err(TrustPoliciesError::Superseded)));
}

#[tokio::test]
async fn refuses_to_keep_a_version_that_does_not_follow_the_one_in_force() {
    let (policies, repository) = (trust_policies().await, Uuid::now_v7());

    let kept = policies.keep(&declared(repository, 2, "skipping")).await;

    assert!(matches!(kept, Err(TrustPoliciesError::Superseded)));
}
