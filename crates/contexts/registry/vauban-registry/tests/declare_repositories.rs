use sqlx::PgPool;
use vauban_ecosystem::contract::Ecosystem;
use vauban_registry::application::declare_repositories;
use vauban_registry::application::port::Repositories;
use vauban_registry::domain::{
    DeclaredKind, RepositoryDeclaration, RepositoryKind, RepositoryName, RepositoryRules,
};
use vauban_registry::infrastructure::postgres::PostgresRepositories;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn repositories() -> PostgresRepositories {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PostgresRepositories::new(
        PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts"),
    )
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
    declare_repositories(&repositories, &[declared])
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
    declare_repositories(&repositories, &[declared])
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
    declare_repositories(&repositories, &[declared])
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
    declare_repositories(&repositories, std::slice::from_ref(&declared))
        .await
        .unwrap();
    let kept = repositories.find(&name).await.unwrap().expect("declared");
    assert_eq!(kept.rules(), declared.rules);
}

#[tokio::test]
async fn declaring_again_applies_changed_rules_to_a_kept_repository() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, &[local(&name)])
        .await
        .unwrap();
    let declared: RepositoryDeclaration = format!("{name};immutable").parse().unwrap();
    declare_repositories(&repositories, &[declared])
        .await
        .unwrap();
    let kept = repositories.find(&name).await.unwrap().expect("declared");
    assert!(kept.rules().is_immutable);
}

#[tokio::test]
async fn a_declared_name_becomes_a_local_oci_repository() {
    let repositories = repositories().await;
    let name = unique_name();
    declare_repositories(&repositories, &[local(&name)])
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
    declare_repositories(&repositories, &[local(&name)])
        .await
        .unwrap();
    let first = repositories.find(&name).await.unwrap();
    declare_repositories(&repositories, &[local(&name)])
        .await
        .unwrap();
    assert_eq!(repositories.find(&name).await.unwrap(), first);
}
