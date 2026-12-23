//! Each repository's trust policy in PostgreSQL, one version after another.

use sqlx::PgPool;
use sqlx::types::Json;
use uuid::Uuid;
use vauban_provenance::application::port::{
    KeptKeys, KeptTrustKeys, TrustPolicies, TrustPoliciesError,
};
use vauban_provenance::contract::{
    HeldUnder, ProvenanceRevisions, REPOSITORY_TRUST_CHANGED, SignatureShortfall, SignatureStanding,
};
use vauban_provenance::domain::{Assurance, KeptSigner, Signer, TrustPolicy, TrustedWorkflow};
use vauban_provenance::infrastructure::{PostgresProvenance, PostgresTrustPolicies};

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
        workflows: Vec::new(),
        keys: vec!["a key as declared".to_owned()],

        algorithms: None,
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

/// The release before kept no workflow, and named none of the columns it did not know.
#[tokio::test]
async fn a_policy_the_release_before_kept_trusts_no_workflow() {
    let repository = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO trust_policy (repository, version, signers, keys) VALUES ($1, 1, '[]', '{}')",
    )
    .bind(repository)
    .execute(&pool().await)
    .await
    .expect("the release before keeps a policy");

    let current = trust_policies().await.current(repository).await;

    assert_eq!(current.unwrap().workflows, Vec::new());
}

/// `repository`'s trust as the release before reads it: the signers and the keys, and no workflow.
async fn as_the_release_before_reads_it(repository: Uuid) -> TrustPolicy {
    let (version, signers, keys): (i64, Json<Vec<Signer>>, Vec<String>) =
        sqlx::query_as("SELECT version, signers, keys FROM trust_policy WHERE repository = $1")
            .bind(repository)
            .fetch_one(&pool().await)
            .await
            .expect("the policy is kept");
    TrustPolicy {
        repository,
        version,
        signers: signers.0,
        workflows: Vec::new(),
        keys,
        algorithms: None,
    }
}

#[tokio::test]
async fn what_a_trusted_workflow_signed_stands_signed_by_untrusted_in_the_release_before() {
    let repository = Uuid::now_v7();
    let trusted = TrustedWorkflow {
        workflow: "https://github.com/acme/app/.github/workflows/release.yml".to_owned(),
        issuer: "https://token.actions.githubusercontent.com".to_owned(),
    };
    let run = Signer {
        identity: format!("{}@refs/tags/v1.4.0", trusted.workflow),
        issuer: trusted.issuer.clone(),
    };
    let trusting_a_workflow_alone = TrustPolicy {
        repository,
        version: 1,
        signers: Vec::new(),
        workflows: vec![trusted],
        keys: Vec::new(),
        algorithms: None,
    };
    let policies = trust_policies().await;
    policies
        .keep(&trusting_a_workflow_alone, NAME)
        .await
        .unwrap();

    let read_before = as_the_release_before_reads_it(repository).await;

    assert_eq!(
        read_before.standing(
            &[KeptSigner {
                signer: run.clone(),
                assurance: Assurance::InclusionProof,
                algorithms: None,
            }],
            &[]
        ),
        SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
            identity: run.identity,
            issuer: Some(run.issuer),
        })
    );
}

#[tokio::test]
async fn reads_back_the_workflows_a_policy_trusts() {
    let repository = Uuid::now_v7();
    let trusting_a_workflow = TrustPolicy {
        workflows: vec![TrustedWorkflow {
            workflow: "https://github.com/acme/app/.github/workflows/release.yml".to_owned(),
            issuer: "https://token.actions.githubusercontent.com".to_owned(),
        }],
        ..declared(repository, 1, "first")
    };
    let policies = trust_policies().await;
    policies.keep(&trusting_a_workflow, NAME).await.unwrap();

    let current = policies.current(repository).await;

    assert_eq!(current.unwrap(), trusting_a_workflow);
}

#[tokio::test]
async fn reads_back_the_algorithms_a_policy_accepts() {
    let repository = Uuid::now_v7();
    let accepting_p384_alone = TrustPolicy {
        algorithms: Some(vec!["ecdsa-p384".to_owned()]),
        ..declared(repository, 1, "first")
    };
    let policies = trust_policies().await;
    policies.keep(&accepting_p384_alone, NAME).await.unwrap();

    let current = policies.current(repository).await;

    assert_eq!(current.unwrap(), accepting_p384_alone);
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

/// The revision of an artefact nothing is kept of, as `authority` holds it.
async fn revision_under(authority: Uuid) -> i64 {
    let held = HeldUnder {
        artefact: format!("sha256:{}", "0".repeat(64)),
        authority,
    };
    PostgresProvenance::new(pool().await)
        .provenance_revisions(&[held])
        .await
        .expect("the read model is readable")[0]
}

#[tokio::test]
async fn a_trust_declared_moves_the_revision_of_what_its_repository_holds() {
    let (policies, repository) = (trust_policies().await, Uuid::now_v7());
    let before = revision_under(repository).await;

    policies
        .keep(&declared(repository, 1, "first"), NAME)
        .await
        .unwrap();

    assert!(revision_under(repository).await > before);
}

#[tokio::test]
async fn a_trust_declared_leaves_the_revision_another_repository_holds_it_at() {
    let (policies, repository, another) = (trust_policies().await, Uuid::now_v7(), Uuid::now_v7());
    let before = revision_under(another).await;

    policies
        .keep(&declared(repository, 1, "first"), NAME)
        .await
        .unwrap();

    assert_eq!(revision_under(another).await, before);
}

#[tokio::test]
async fn a_trust_withdrawn_moves_the_revision_on_again() {
    let (policies, repository) = (trust_policies().await, Uuid::now_v7());
    policies
        .keep(&declared(repository, 1, "first"), NAME)
        .await
        .unwrap();
    let trusting = revision_under(repository).await;
    let nobody = TrustPolicy {
        signers: Vec::new(),
        workflows: Vec::new(),
        keys: Vec::new(),
        ..declared(repository, 2, "")
    };

    policies.keep(&nobody, NAME).await.unwrap();

    assert!(revision_under(repository).await > trusting);
}

/// Whether the role serve and work run as may delete rows of `table`.
async fn may_delete_from(table: &str) -> bool {
    sqlx::query_scalar("SELECT has_table_privilege('vauban_app', $1, 'DELETE')")
        .bind(table)
        .fetch_one(&pool().await)
        .await
        .expect("the privileges are readable")
}

#[tokio::test]
async fn no_trust_declared_is_ever_deleted_so_its_version_never_comes_back() {
    assert!(!may_delete_from("trust_policy").await);
}

#[tokio::test]
async fn nothing_kept_of_an_artefact_s_provenance_is_ever_deleted_so_its_revision_never_comes_back()
{
    assert!(!may_delete_from("provenance_recorded").await);
}

const KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJ0zV17pJY5lcrJjyWiPoGSBezCXX\n9NKV7UKHQjmSIIZk5UiVQtfrNu7xwUzjchFJsdPIttTevj4Rl8mmtquRLg==\n-----END PUBLIC KEY-----\n";

#[tokio::test]
async fn rewriting_a_version_s_keys_changes_nothing_else_of_it() {
    let (policies, repository) = (trust_policies().await, Uuid::now_v7());
    policies
        .keep(&declared(repository, 1, "first"), NAME)
        .await
        .expect("kept");

    policies
        .rewrite_keys(&KeptKeys {
            repository,
            version: 1,
            keys: vec![KEY.to_owned()],
        })
        .await
        .expect("rewritten");

    assert_eq!(
        policies.current(repository).await.expect("readable"),
        TrustPolicy {
            keys: vec![KEY.to_owned()],
            ..declared(repository, 1, "first")
        }
    );
}

#[tokio::test]
async fn reads_the_keys_kept_by_the_version_after_the_one_named() {
    let (policies, repository) = (trust_policies().await, Uuid::now_v7());
    for (version, identity) in [(1, "first"), (2, "second")] {
        policies
            .keep(&declared(repository, version, identity), NAME)
            .await
            .expect("kept");
    }
    let first = KeptKeys {
        repository,
        version: 1,
        keys: vec!["a key as declared".to_owned()],
    };

    let next = policies.kept_keys(Some(&first), 1).await.expect("readable");

    assert_eq!(
        next,
        vec![KeptKeys {
            version: 2,
            ..first
        }]
    );
}
