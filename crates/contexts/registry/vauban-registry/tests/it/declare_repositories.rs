use sqlx::PgPool;

use crate::oci::{Accounted, RecordingTrail};
use vauban_ecosystem::contract::Ecosystem;
use vauban_registry::application::port::Repositories;
use vauban_registry::application::{
    DeclarationError, declare_repositories, unenforced_below_a_remote,
};
use vauban_registry::contract::{
    ENFORCEMENT_ENABLED, REPOSITORY_DECLARED_ITSELF, REPOSITORY_HOLDINGS_CHANGED,
};
use vauban_registry::domain::{
    DeclaredKind, Repository, RepositoryDeclaration, RepositoryKind, RepositoryName,
    RepositoryRules,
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
        ecosystem: Ecosystem::Oci,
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
async fn declaring_an_upstream_replaces_one_kept_with_credentials() {
    let repositories = repositories().await;
    let name = unique_name();
    let kept_with_credentials = RepositoryDeclaration {
        kind: DeclaredKind::Remote("https://robot:hunter2@ghcr.io".parse().unwrap()),
        ..local(&name)
    };
    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[kept_with_credentials],
    )
    .await
    .unwrap();

    let declared: RepositoryDeclaration = format!("{name}=ghcr.io").parse().unwrap();
    declare_repositories(&repositories, &RecordingTrail::default(), &[declared])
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

/// How many events of `topic` the outbox holds about `repository`.
async fn published(topic: &str, repository: &RepositoryName) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE topic = $1 AND payload->>'repository' = $2",
    )
    .bind(topic)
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
    assert_eq!(published(REPOSITORY_HOLDINGS_CHANGED, &name).await, 1);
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
    assert_eq!(published(REPOSITORY_HOLDINGS_CHANGED, &name).await, 0);
}

#[tokio::test]
async fn a_repository_declared_npm_is_kept_as_an_npm_repository() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[declared(&format!("{name};ecosystem=npm"))],
    )
    .await
    .unwrap();
    let kept = repositories.find(&name).await.unwrap().expect("declared");
    assert_eq!(kept.ecosystem(), Ecosystem::Npm);
}

#[tokio::test]
async fn refuses_to_start_when_a_kept_repository_is_declared_in_another_ecosystem() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, &RecordingTrail::default(), &[local(&name)])
        .await
        .unwrap();
    let npm = declared(&format!("{name};ecosystem=npm"));

    let refused = declare_repositories(&repositories, &RecordingTrail::default(), &[npm]).await;

    assert!(matches!(
        refused,
        Err(DeclarationError::EcosystemChanged { repository, kept: Ecosystem::Oci, declared: Ecosystem::Npm })
            if repository == name
    ));
}

#[tokio::test]
async fn refuses_a_group_whose_members_span_ecosystems() {
    let repositories = repositories().await;
    let (oci, npm, group) = (unique_name(), unique_name(), unique_name());
    let declarations = [
        local(&oci),
        declared(&format!("{npm};ecosystem=npm")),
        declared(&format!("{group}=[{oci}+{npm}]")),
    ];

    let refused =
        declare_repositories(&repositories, &RecordingTrail::default(), &declarations).await;

    assert!(matches!(
        refused,
        Err(DeclarationError::MemberOfAnotherEcosystem { repository, member, .. })
            if repository == group && member == npm
    ));
}

#[tokio::test]
async fn refuses_a_group_declared_in_another_ecosystem_than_its_members() {
    let repositories = repositories().await;
    let (member, group) = (unique_name(), unique_name());
    declare_repositories(&repositories, &RecordingTrail::default(), &[local(&member)])
        .await
        .unwrap();
    let npm_group = declared(&format!("{group}=[{member}];ecosystem=npm"));

    let refused =
        declare_repositories(&repositories, &RecordingTrail::default(), &[npm_group]).await;

    assert!(matches!(
        refused,
        Err(DeclarationError::MemberOfAnotherEcosystem { repository, member: oci, member_ecosystem: Ecosystem::Oci, .. })
            if repository == group && oci == member
    ));
}

#[tokio::test]
async fn a_group_of_npm_repositories_declared_npm_is_kept_as_an_npm_repository() {
    let repositories = repositories().await;
    let (member, group) = (unique_name(), unique_name());
    let declarations = [
        declared(&format!("{member};ecosystem=npm")),
        declared(&format!("{group}=[{member}];ecosystem=npm")),
    ];

    declare_repositories(&repositories, &RecordingTrail::default(), &declarations)
        .await
        .unwrap();

    let kept = repositories.find(&group).await.unwrap().expect("declared");
    assert_eq!(kept.ecosystem(), Ecosystem::Npm);
}

async fn declare(repositories: &PostgresRepositories, declared: &str) {
    let declared = declared.parse().expect("a readable declaration");
    declare_repositories(repositories, &RecordingTrail::default(), &[declared])
        .await
        .expect("the declaration is accepted");
}

/// A remote of a whole registry declared under `rules`, and a repository reached below it.
async fn reached_below_a_remote(
    repositories: &PostgresRepositories,
    rules: &str,
) -> (RepositoryName, RepositoryName) {
    let remote = unique_name();
    declare(repositories, &format!("{remote}=registry.example{rules}")).await;
    let kept = repositories.find(&remote).await.unwrap().expect("declared");
    let name: RepositoryName = format!("{remote}/app").parse().unwrap();
    let upstream = kept.upstream().expect("a remote's").below("app");
    let reached = Repository::remote(name.clone(), Ecosystem::Oci, upstream).below(&kept);
    repositories.create(&reached).await.unwrap();
    (remote, name)
}

#[tokio::test]
async fn a_repository_reached_below_a_remote_answers_to_its_own_line_once_declared_itself() {
    let repositories = repositories().await;
    let (_, name) = reached_below_a_remote(&repositories, "").await;

    declare(&repositories, &format!("{name}=registry.example/app")).await;

    let kept = repositories.find(&name).await.unwrap().expect("kept");
    assert_eq!(kept.authority(), kept.id());
}

#[tokio::test]
async fn a_line_silent_on_enforcement_leaves_a_repository_enforcing_policy_as_its_remote_did() {
    let repositories = repositories().await;
    let (_, name) = reached_below_a_remote(&repositories, ";enforce").await;

    declare(&repositories, &format!("{name}=registry.example/app")).await;

    let kept = repositories.find(&name).await.unwrap().expect("kept");
    assert_eq!(
        (kept.declared_by(), kept.is_enforcement_enabled()),
        (None, true)
    );
}

/// Declares `remote` under `rules`, and `name` below it by a line silent on enforcement, in one list.
async fn declare_both(
    repositories: &PostgresRepositories,
    trail: &RecordingTrail,
    (remote, rules): (&RepositoryName, &str),
    name: &RepositoryName,
) {
    declare_repositories(
        repositories,
        trail,
        &[
            declared(&format!("{remote}=registry.example{rules}")),
            declared(&format!("{name}=registry.example/app")),
        ],
    )
    .await
    .expect("the declaration is accepted");
}

#[tokio::test]
async fn a_line_silent_on_enforcement_keeps_what_was_in_force_before_the_remote_s_line_changed() {
    let repositories = repositories().await;
    let (remote, name) = reached_below_a_remote(&repositories, ";enforce").await;
    let trail = RecordingTrail::default();

    declare_both(&repositories, &trail, (&remote, ";enforce=off"), &name).await;

    assert!(is_enforcing(&repositories, &name).await);
}

#[tokio::test]
async fn a_line_silent_on_enforcement_starts_it_as_the_remote_s_line_does_in_the_same_list() {
    let repositories = repositories().await;
    let (remote, name) = reached_below_a_remote(&repositories, "").await;
    let trail = RecordingTrail::default();

    declare_both(&repositories, &trail, (&remote, ";enforce"), &name).await;

    assert!(is_enforcing(&repositories, &name).await);
    assert!(trail.accounted().contains(&Accounted::EnforcementDeclared {
        repository: name.to_string(),
        is_enforced: true,
    }));
}

#[tokio::test]
async fn a_repository_declared_itself_keeps_its_enforcement_when_the_remote_s_line_changes_later() {
    let repositories = repositories().await;
    let (remote, name) = reached_below_a_remote(&repositories, ";enforce").await;
    let trail = RecordingTrail::default();
    declare_both(&repositories, &trail, (&remote, ";enforce"), &name).await;

    declare_both(&repositories, &trail, (&remote, ";enforce=off"), &name).await;

    assert!(is_enforcing(&repositories, &name).await);
}

#[tokio::test]
async fn a_new_remote_below_one_that_enforces_policy_enforces_it_too_on_the_declaration_s_account()
{
    let repositories = repositories().await;
    let remote = unique_name();
    declare(&repositories, &format!("{remote}=registry.example;enforce")).await;
    let trail = RecordingTrail::default();
    let name: RepositoryName = format!("{remote}/app").parse().unwrap();

    declare_both(&repositories, &trail, (&remote, ""), &name).await;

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
async fn a_new_remote_enforces_policy_as_the_one_above_it_declared_in_the_same_list() {
    let repositories = repositories().await;
    let remote = unique_name();
    let name: RepositoryName = format!("{remote}/app").parse().unwrap();

    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[
            declared(&format!("{name}=registry.example/app")),
            declared(&format!("{remote}=registry.example;enforce")),
        ],
    )
    .await
    .unwrap();

    assert!(is_enforcing(&repositories, &name).await);
}

#[tokio::test]
async fn a_new_remote_enforces_policy_as_the_kept_one_above_it_starts_to_in_the_same_list() {
    let repositories = repositories().await;
    let remote = unique_name();
    declare(&repositories, &format!("{remote}=registry.example")).await;
    let name: RepositoryName = format!("{remote}/app").parse().unwrap();
    let trail = RecordingTrail::default();

    declare_both(&repositories, &trail, (&remote, ";enforce"), &name).await;

    assert!(is_enforcing(&repositories, &name).await);
}

#[tokio::test]
async fn a_new_remote_enforces_nothing_as_the_kept_one_above_it_stops_to_in_the_same_list() {
    let repositories = repositories().await;
    let remote = unique_name();
    declare(&repositories, &format!("{remote}=registry.example;enforce")).await;
    let name: RepositoryName = format!("{remote}/app").parse().unwrap();
    let trail = RecordingTrail::default();

    declare_both(&repositories, &trail, (&remote, ";enforce=off"), &name).await;

    assert!(!is_enforcing(&repositories, &name).await);
}

#[tokio::test]
async fn a_new_remote_that_says_enforce_off_enforces_nothing_below_one_that_does() {
    let repositories = repositories().await;
    let remote = unique_name();
    declare(&repositories, &format!("{remote}=registry.example;enforce")).await;
    let name: RepositoryName = format!("{remote}/app").parse().unwrap();

    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[
            declared(&format!("{remote}=registry.example;enforce")),
            declared(&format!("{name}=registry.example/app;enforce=off")),
        ],
    )
    .await
    .unwrap();

    assert!(!is_enforcing(&repositories, &name).await);
}

#[tokio::test]
async fn a_new_remote_of_another_upstream_enforces_policy_as_the_one_above_it() {
    let repositories = repositories().await;
    let remote = unique_name();
    declare(&repositories, &format!("{remote}=registry.example;enforce")).await;
    let name: RepositoryName = format!("{remote}/app").parse().unwrap();

    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[
            declared(&format!("{remote}=registry.example")),
            declared(&format!("{name}=ghcr.io/app")),
        ],
    )
    .await
    .unwrap();

    assert!(is_enforcing(&repositories, &name).await);
}

#[tokio::test]
async fn a_new_remote_takes_nothing_from_one_above_it_the_list_leaves_out() {
    let repositories = repositories().await;
    let remote = unique_name();
    declare(&repositories, &format!("{remote}=registry.example;enforce")).await;
    let name: RepositoryName = format!("{remote}/app").parse().unwrap();

    declare(&repositories, &format!("{name}=registry.example/app")).await;

    assert!(!is_enforcing(&repositories, &name).await);
}

#[tokio::test]
async fn a_new_remote_takes_nothing_past_a_local_repository_between_it_and_the_one_above() {
    let repositories = repositories().await;
    let remote = unique_name();
    let name: RepositoryName = format!("{remote}/team/app").parse().unwrap();

    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[
            declared(&format!("{remote}=registry.example;enforce")),
            declared(&format!("{remote}/team")),
            declared(&format!("{name}=registry.example/team/app")),
        ],
    )
    .await
    .unwrap();

    assert!(!is_enforcing(&repositories, &name).await);
}

#[tokio::test]
async fn a_new_remote_below_an_image_reached_there_enforces_policy_as_the_remote_does() {
    let repositories = repositories().await;
    let (remote, reached) = reached_below_a_remote(&repositories, ";enforce").await;
    let name: RepositoryName = format!("{reached}/debug").parse().unwrap();

    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[
            declared(&format!("{remote}=registry.example;enforce")),
            declared(&format!("{name}=registry.example/app/debug")),
        ],
    )
    .await
    .unwrap();

    assert!(is_enforcing(&repositories, &name).await);
}

#[tokio::test]
async fn a_new_local_repository_named_below_a_remote_takes_nothing_from_it() {
    let repositories = repositories().await;
    let remote = unique_name();
    declare(&repositories, &format!("{remote}=registry.example;enforce")).await;
    let name: RepositoryName = format!("{remote}/app").parse().unwrap();

    declare_repositories(
        &repositories,
        &RecordingTrail::default(),
        &[
            declared(&format!("{remote}=registry.example;enforce")),
            declared(&name.to_string()),
        ],
    )
    .await
    .unwrap();

    assert!(!is_enforcing(&repositories, &name).await);
}

/// A remote that enforces policy above one that doesn't, kept so, and the lower one's name.
async fn unenforced_below(repositories: &PostgresRepositories) -> (RepositoryName, RepositoryName) {
    let remote = unique_name();
    let name: RepositoryName = format!("{remote}/app").parse().unwrap();
    declare(repositories, &format!("{name}=registry.example/app")).await;
    declare(repositories, &format!("{remote}=registry.example;enforce")).await;
    (remote, name)
}

#[tokio::test]
async fn tells_a_remote_that_enforces_nothing_below_one_that_does_when_its_line_is_silent() {
    let repositories = repositories().await;
    let (remote, name) = unenforced_below(&repositories).await;
    let lines = [
        declared(&format!("{remote}=registry.example;enforce")),
        declared(&format!("{name}=registry.example/app")),
    ];

    let told = unenforced_below_a_remote(&repositories, &lines).await;

    assert_eq!(told.unwrap(), [(name, remote)]);
}

#[tokio::test]
async fn tells_nothing_of_a_remote_whose_line_says_enforce_off() {
    let repositories = repositories().await;
    let (remote, name) = unenforced_below(&repositories).await;
    let lines = [
        declared(&format!("{remote}=registry.example;enforce")),
        declared(&format!("{name}=registry.example/app;enforce=off")),
    ];

    let told = unenforced_below_a_remote(&repositories, &lines).await;

    assert_eq!(told.unwrap(), []);
}

#[tokio::test]
async fn a_repository_reached_below_a_retired_remote_is_in_service_once_declared_itself() {
    let repositories = repositories().await;
    let (remote, name) = reached_below_a_remote(&repositories, "").await;
    repositories.retire(&remote).await.unwrap();

    declare(&repositories, &format!("{name}=registry.example/app")).await;

    let kept = repositories.find(&name).await.unwrap().expect("kept");
    assert!(!kept.is_retired());
}

#[tokio::test]
async fn accounts_once_for_a_repository_reached_below_a_remote_then_declared_itself() {
    let repositories = repositories().await;
    let (_, name) = reached_below_a_remote(&repositories, "").await;
    let line = [declared(&format!("{name}=registry.example/app"))];
    let trail = RecordingTrail::default();

    declare_repositories(&repositories, &trail, &line)
        .await
        .unwrap();
    declare_repositories(&repositories, &trail, &line)
        .await
        .unwrap();

    assert_eq!(
        trail.accounted(),
        [Accounted::DeclaredItself {
            repository: name.to_string(),
        }]
    );
}

#[tokio::test]
async fn publishes_that_a_repository_reached_below_a_remote_was_declared_itself() {
    let repositories = repositories().await;
    let (_, name) = reached_below_a_remote(&repositories, "").await;

    declare(&repositories, &format!("{name}=registry.example/app")).await;

    assert_eq!(
        (
            published(REPOSITORY_DECLARED_ITSELF, &name).await,
            published(REPOSITORY_HOLDINGS_CHANGED, &name).await
        ),
        (1, 1)
    );
}

#[tokio::test]
async fn a_remote_declared_above_a_kept_repository_does_not_take_it_below() {
    let repositories = repositories().await;
    let remote = unique_name();
    let name: RepositoryName = format!("{remote}/app").parse().unwrap();
    declare(&repositories, &name.to_string()).await;

    declare(&repositories, &format!("{remote}=registry.example")).await;

    let kept = repositories.find(&name).await.unwrap().expect("kept");
    assert_eq!(kept.declared_by(), None);
}
