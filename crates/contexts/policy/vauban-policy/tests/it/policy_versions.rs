use sqlx::PgPool;
use time::OffsetDateTime;
use time::macros::datetime;
use tokio::sync::Mutex;
use uuid::Uuid;
use vauban_policy::application::port::{Policies, PoliciesError};
use vauban_policy::application::{export_policy, import_policy};
use vauban_policy::contract::PolicyState;
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const NOW: OffsetDateTime = datetime!(2026-12-05 12:00 UTC);

/// The policy is one for the whole install, so these tests take turns.
static THE_POLICY: Mutex<()> = Mutex::const_new(());

async fn policies() -> PostgresPolicies {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    PostgresPolicies::new(pool)
}

fn text_of_a_new_policy() -> String {
    Policy::new(vec![AuthoredRule {
        id: format!("signed-{}", Uuid::now_v7().simple()),
        author: "alice".to_owned(),
        modified_at: NOW,
        disabled_for: vec![],
        rule: Rule::SignatureRequired,
    }])
    .expect("one rule")
    .to_text()
}

#[tokio::test]
async fn importing_a_change_bumps_the_policy_version() {
    let _turn = THE_POLICY.lock().await;
    let policies = policies().await;
    let (version, _) = policies.current().await.unwrap();
    let imported = import_policy(&policies, &text_of_a_new_policy(), "bob", NOW).await;
    assert_eq!(imported.unwrap(), version + 1);
}

#[tokio::test]
async fn importing_a_change_publishes_that_the_policy_changed() {
    let _turn = THE_POLICY.lock().await;
    let policies = policies().await;
    let imported = import_policy(&policies, &text_of_a_new_policy(), "bob", NOW).await;
    let pool = crate::verdict_inputs_published::pool().await;
    assert!(
        crate::verdict_inputs_published::is_published(&pool, "policy", imported.unwrap()).await
    );
}

#[tokio::test]
async fn importing_the_exported_text_keeps_the_policy_version() {
    let _turn = THE_POLICY.lock().await;
    let policies = policies().await;
    let (version, _) = policies.current().await.unwrap();
    let exported = export_policy(&policies).await.unwrap();
    let imported = import_policy(&policies, &exported, "bob", NOW).await;
    assert_eq!(imported.unwrap(), version);
}

#[tokio::test]
async fn the_policy_is_exported_as_the_text_last_imported() {
    let _turn = THE_POLICY.lock().await;
    let policies = policies().await;
    let text = text_of_a_new_policy();
    import_policy(&policies, &text, "alice", NOW).await.unwrap();
    assert_eq!(export_policy(&policies).await.unwrap(), text);
}

#[tokio::test]
async fn a_policy_superseded_meanwhile_is_not_overwritten() {
    let _turn = THE_POLICY.lock().await;
    let policies = policies().await;
    let (version, current) = policies.current().await.unwrap();
    policies.supersede(version, &current).await.unwrap();
    let stale = policies.supersede(version, &Policy::default()).await;
    assert!(matches!(stale, Err(PoliciesError::Superseded)));
}

#[tokio::test]
async fn a_refusal_other_than_a_version_taken_meanwhile_reads_as_unavailable() {
    let policies = policies().await;
    let refused = policies.supersede(-1, &Policy::default()).await;
    assert!(matches!(refused, Err(PoliciesError::Unavailable(_))));
}

#[tokio::test]
async fn the_current_policy_version_is_read_without_the_policy() {
    let _turn = THE_POLICY.lock().await;
    let policies = policies().await;
    let imported = import_policy(&policies, &text_of_a_new_policy(), "bob", NOW)
        .await
        .unwrap();
    assert_eq!(policies.current_version().await.unwrap(), imported);
}

#[tokio::test]
async fn a_policy_imported_is_reported_as_set() {
    let _turn = THE_POLICY.lock().await;
    let policies = policies().await;

    import_policy(&policies, &text_of_a_new_policy(), "alice", NOW)
        .await
        .unwrap();

    assert!(policies.is_policy_set().await.unwrap());
}
