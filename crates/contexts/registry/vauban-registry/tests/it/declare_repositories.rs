use sqlx::PgPool;

use crate::oci::{Accounted, RecordingTrail};
use vauban_ecosystem::contract::Ecosystem;
use vauban_registry::application::port::Repositories;
use vauban_registry::application::{DeclarationError, declare_repositories};
use vauban_registry::contract::{ENFORCEMENT_ENABLED, REPOSITORY_HOLDINGS_CHANGED};
use vauban_registry::domain::{
    DeclaredKind, RepositoryDeclaration, RepositoryKind, RepositoryName, RepositoryRules,
};
use vauban_registry::infrastructure::postgres::PostgresRepositories;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn repositories() -> PostgresRepositories {
    PostgresRepositories::new(pool().await)
}

fn unique_name() -> RepositoryName {
    format!("declared/{}", uuid::Uuid::now_v7().simple())
        .parse()
        .expect("a lowercase hex component is a repository name")
}

fn local(name: &RepositoryName) -> RepositoryDeclaration {
    RepositoryDeclaration {
        name: name.clone(),
        kind: DeclaredKind::Local,
        rules: RepositoryRules::default(),
        is_anonymous_readable: false,
        grants: Vec::new(),
    }
}

#[tokio::test]
async fn a_declared_upstream_makes_a_remote_repository() {
    let repositories = repositories().await;
    let name = unique_name();
    let declared: RepositoryDeclaration = format!("{name}=registry-1.docker.io").parse().unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[declared])
        .await
        .unwrap();
    let kept = repositories.find(&name).await.unwrap().expect("declared");
    assert_eq!(kept.kind(), RepositoryKind::Remote);
    assert_eq!(
        kept.upstream().map(ToString::to_string),
        Some("https://registry-1.docker.io".to_owned())
    );
}

#[tokio::test]
async fn a_declared_group_makes_a_virtual_repository_over_its_members_in_order() {
    let repositories = repositories().await;
    let name = unique_name();
    let declared: RepositoryDeclaration = format!("{name}=[dockerhub+team/app]").parse().unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[declared])
        .await
        .unwrap();
    let kept = repositories.find(&name).await.unwrap().expect("declared");
    assert_eq!(kept.kind(), RepositoryKind::Virtual);
    let members: Vec<String> = kept.members().iter().map(ToString::to_string).collect();
    assert_eq!(members, ["dockerhub", "team/app"]);
}

#[tokio::test]
async fn a_declared_rule_is_kept_with_the_repository() {
    let repositories = repositories().await;
    let name = unique_name();
    let declared: RepositoryDeclaration = format!("{name};immutable").parse().unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[declared])
        .await
        .unwrap();
    let kept = repositories.find(&name).await.unwrap().expect("declared");
    assert!(kept.rules().is_immutable);
}

#[tokio::test]
async fn declared_retention_and_quota_are_kept_with_the_repository() {
    let repositories = repositories().await;
    let name = unique_name();
    let declared: RepositoryDeclaration = format!("{name};keep-days=30;keep-last=5;quota=2GiB")
        .parse()
        .unwrap();
    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        std::slice::from_ref(&declared),
    )
    .await
    .unwrap();
    let kept = repositories.find(&name).await.unwrap().expect("declared");
    assert_eq!(kept.rules(), declared.rules);
}

#[tokio::test]
async fn declaring_again_applies_changed_rules_to_a_kept_repository() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, &RecordingTrail::default(), &[local(&name)])
        .await
        .unwrap();
    let declared: RepositoryDeclaration = format!("{name};immutable").parse().unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[declared])
        .await
        .unwrap();
    let kept = repositories.find(&name).await.unwrap().expect("declared");
    assert!(kept.rules().is_immutable);
}

#[tokio::test]
async fn a_declared_name_becomes_a_local_oci_repository() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, &RecordingTrail::default(), &[local(&name)])
        .await
        .unwrap();
    let declared = repositories.find(&name).await.unwrap().expect("declared");
    assert_eq!(declared.kind(), RepositoryKind::Local);
    assert_eq!(declared.ecosystem(), Ecosystem::Oci);
}

#[tokio::test]
async fn declaring_a_repository_already_kept_changes_nothing() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, &RecordingTrail::default(), &[local(&name)])
        .await
        .unwrap();
    let first = repositories.find(&name).await.unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[local(&name)])
        .await
        .unwrap();
    assert_eq!(repositories.find(&name).await.unwrap(), first);
}

fn declared(text: &str) -> RepositoryDeclaration {
    text.parse().expect("a declaration")
}

async fn is_enforcing(repositories: &PostgresRepositories, name: &RepositoryName) -> bool {
    repositories
        .find(name)
        .await
        .expect("the repositories answer")
        .expect("declared")
        .is_enforcement_enabled()
}

#[tokio::test]
async fn a_repository_declared_enforcing_enforces_policy_from_its_first_start() {
    let repositories = repositories().await;
    let name = unique_name();

    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[declared(&format!("{name};enforce"))],
    )
    .await
    .unwrap();

    assert!(is_enforcing(&repositories, &name).await);
}

#[tokio::test]
async fn declaring_enforce_makes_a_kept_repository_enforce_policy_on_the_declaration_s_account() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, &RecordingTrail::default(), &[local(&name)])
        .await
        .unwrap();
    let trail = RecordingTrail::default();

    declare_repositories(
        &repositories,
        &trail,
        &[declared(&format!("{name};enforce"))],
    )
    .await
    .unwrap();

    assert_eq!(
        (is_enforcing(&repositories, &name).await, trail.accounted()),
        (
            true,
            vec![Accounted::EnforcementDeclared {
                repository: name.to_string(),
                is_enforced: true,
            }]
        )
    );
}

#[tokio::test]
async fn declaring_enforce_on_a_kept_repository_publishes_that_it_enforces_policy() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, &RecordingTrail::default(), &[local(&name)])
        .await
        .unwrap();

    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[declared(&format!("{name};enforce"))],
    )
    .await
    .unwrap();

    let published: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE topic = $1 AND payload->>'repository' = $2",
    )
    .bind(ENFORCEMENT_ENABLED)
    .bind(name.to_string())
    .fetch_one(&pool().await)
    .await
    .expect("the outbox is readable");
    assert_eq!(published, 1);
}

#[tokio::test]
async fn declaring_enforce_off_makes_a_kept_repository_stop_enforcing_policy() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[declared(&format!("{name};enforce"))],
    )
    .await
    .unwrap();
    let trail = RecordingTrail::default();

    declare_repositories(
        &repositories,
        &trail,
        &[declared(&format!("{name};enforce=off"))],
    )
    .await
    .unwrap();

    assert_eq!(
        (is_enforcing(&repositories, &name).await, trail.accounted()),
        (
            false,
            vec![Accounted::EnforcementDeclared {
                repository: name.to_string(),
                is_enforced: false,
            }]
        )
    );
}

#[tokio::test]
async fn dropping_the_enforce_rule_leaves_enforcement_as_it_is_and_to_the_screen() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[declared(&format!("{name};enforce"))],
    )
    .await
    .unwrap();
    let trail = RecordingTrail::default();

    declare_repositories(&repositories, &trail, &[local(&name)])
        .await
        .unwrap();

    let kept = repositories.find(&name).await.unwrap().expect("declared");
    assert_eq!(
        (
            kept.is_enforcement_enabled(),
            kept.rules().enforcement,
            trail.accounted()
        ),
        (true, None, Vec::new())
    );
}

#[tokio::test]
async fn declaring_the_same_enforcement_again_accounts_nothing() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[declared(&format!("{name};enforce"))],
    )
    .await
    .unwrap();
    let trail = RecordingTrail::default();

    declare_repositories(
        &repositories,
        &trail,
        &[declared(&format!("{name};enforce"))],
    )
    .await
    .unwrap();

    assert!(trail.accounted().is_empty());
}

#[tokio::test]
async fn declaring_another_upstream_points_a_kept_remote_at_it() {
    let repositories = repositories().await;
    let name = unique_name();
    let first: RepositoryDeclaration = format!("{name}=registry-1.docker.io").parse().unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[first])
        .await
        .unwrap();
    let moved: RepositoryDeclaration = format!("{name}=ghcr.io").parse().unwrap();

    declare_repositories(&repositories, &RecordingTrail::default(), &[moved])
        .await
        .unwrap();

    let kept = repositories.find(&name).await.unwrap().expect("declared");
    assert_eq!(
        kept.upstream().map(ToString::to_string),
        Some("https://ghcr.io".to_owned())
    );
}

#[tokio::test]
async fn accounts_for_a_remote_pointed_at_another_upstream() {
    let repositories = repositories().await;
    let name = unique_name();
    let first: RepositoryDeclaration = format!("{name}=registry-1.docker.io").parse().unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[first])
        .await
        .unwrap();
    let moved: RepositoryDeclaration = format!("{name}=ghcr.io").parse().unwrap();
    let trail = RecordingTrail::default();

    declare_repositories(&repositories, &trail, &[moved])
        .await
        .unwrap();

    assert_eq!(
        trail.accounted(),
        [Accounted::UpstreamDeclared {
            repository: name.to_string(),
            upstream: "https://ghcr.io".to_owned(),
        }]
    );
}

#[tokio::test]
async fn accounts_for_nothing_when_the_upstream_declared_is_the_one_kept() {
    let repositories = repositories().await;
    let name = unique_name();
    let declared: RepositoryDeclaration = format!("{name}=registry-1.docker.io").parse().unwrap();
    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        std::slice::from_ref(&declared),
    )
    .await
    .unwrap();
    let trail = RecordingTrail::default();

    declare_repositories(&repositories, &trail, &[declared])
        .await
        .unwrap();

    assert_eq!(trail.accounted(), []);
}

#[tokio::test]
async fn refuses_to_start_when_a_kept_repository_is_declared_as_another_kind() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, &RecordingTrail::default(), &[local(&name)])
        .await
        .unwrap();
    let remote: RepositoryDeclaration = format!("{name}=registry-1.docker.io").parse().unwrap();

    let refused = declare_repositories(&repositories, &RecordingTrail::default(), &[remote]).await;

    assert!(matches!(
        refused,
        Err(DeclarationError::KindChanged { repository, kept: RepositoryKind::Local, declared: RepositoryKind::Remote })
            if repository == name
    ));
}

#[tokio::test]
async fn declaring_other_members_resolves_a_kept_virtual_repository_through_them() {
    let repositories = repositories().await;
    let name = unique_name();
    let first: RepositoryDeclaration = format!("{name}=[team/app+dockerhub]").parse().unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[first])
        .await
        .unwrap();
    let changed: RepositoryDeclaration = format!("{name}=[team/app+ghcr]").parse().unwrap();

    declare_repositories(&repositories, &RecordingTrail::default(), &[changed])
        .await
        .unwrap();

    let kept = repositories.find(&name).await.unwrap().expect("declared");
    let members: Vec<String> = kept.members().iter().map(ToString::to_string).collect();
    assert_eq!(members, ["team/app", "ghcr"]);
}

#[tokio::test]
async fn accounts_for_a_virtual_repository_given_other_members() {
    let repositories = repositories().await;
    let name = unique_name();
    let first: RepositoryDeclaration = format!("{name}=[team/app+dockerhub]").parse().unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[first])
        .await
        .unwrap();
    let changed: RepositoryDeclaration = format!("{name}=[team/app+ghcr]").parse().unwrap();
    let trail = RecordingTrail::default();

    declare_repositories(&repositories, &trail, &[changed])
        .await
        .unwrap();

    assert_eq!(
        trail.accounted(),
        [Accounted::MembersDeclared {
            repository: name.to_string(),
            members: vec!["team/app".to_owned(), "ghcr".to_owned()],
        }]
    );
}

#[tokio::test]
async fn accounts_for_nothing_when_the_members_declared_are_the_ones_kept() {
    let repositories = repositories().await;
    let name = unique_name();
    let declared: RepositoryDeclaration = format!("{name}=[team/app+dockerhub]").parse().unwrap();
    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        std::slice::from_ref(&declared),
    )
    .await
    .unwrap();
    let trail = RecordingTrail::default();

    declare_repositories(&repositories, &trail, &[declared])
        .await
        .unwrap();

    assert_eq!(trail.accounted(), []);
}

/// How many times the outbox says what `repository` holds changed as a whole.
async fn published_repository_holdings_changes(repository: &RepositoryName) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE topic = $1 AND payload->>'repository' = $2",
    )
    .bind(REPOSITORY_HOLDINGS_CHANGED)
    .bind(repository.to_string())
    .fetch_one(&pool().await)
    .await
    .expect("the outbox is readable")
}

#[tokio::test]
async fn declaring_a_repository_immutable_publishes_that_its_holdings_changed() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, &RecordingTrail::default(), &[local(&name)])
        .await
        .unwrap();
    let declared: RepositoryDeclaration = format!("{name};immutable").parse().unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[declared])
        .await
        .unwrap();
    assert_eq!(published_repository_holdings_changes(&name).await, 1);
}

#[tokio::test]
async fn declaring_again_with_the_same_release_rule_publishes_no_holdings_change() {
    let repositories = repositories().await;
    let name = unique_name();
    let declared: RepositoryDeclaration = format!("{name};immutable").parse().unwrap();
    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        std::slice::from_ref(&declared),
    )
    .await
    .unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[declared])
        .await
        .unwrap();
    assert_eq!(published_repository_holdings_changes(&name).await, 0);
}
