use sqlx::PgPool;
use vauban_ecosystem::contract::Ecosystem;
use vauban_registry::application::port::{Repositories, RepositoriesError};
use vauban_registry::contract::ENFORCEMENT_ENABLED;
use vauban_registry::domain::{Repository, RepositoryName, RepositoryRules};
use vauban_registry::infrastructure::postgres::PostgresRepositories;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique_name() -> RepositoryName {
    format!("test/{}", uuid::Uuid::now_v7().simple())
        .parse()
        .expect("a lowercase hex component is a repository name")
}

#[tokio::test]
async fn a_created_repository_is_found_by_its_name() {
    let repositories = PostgresRepositories::new(pool().await);
    let repository = Repository::local(unique_name(), Ecosystem::Oci);
    repositories.create(&repository).await.unwrap();
    let found = repositories.find(repository.name()).await.unwrap();
    assert_eq!(found, Some(repository));
}

#[tokio::test]
async fn a_repository_name_is_held_by_one_repository_only() {
    let repositories = PostgresRepositories::new(pool().await);
    let name = unique_name();
    repositories
        .create(&Repository::local(name.clone(), Ecosystem::Oci))
        .await
        .unwrap();
    let refused = repositories
        .create(&Repository::local(name.clone(), Ecosystem::Oci))
        .await;
    assert!(matches!(refused, Err(RepositoriesError::NameTaken(taken)) if taken == name));
}

#[tokio::test]
async fn an_unknown_name_finds_no_repository() {
    let repositories = PostgresRepositories::new(pool().await);
    assert_eq!(repositories.find(&unique_name()).await.unwrap(), None);
}

#[tokio::test]
async fn a_new_artefact_starts_at_facts_version_zero() {
    let digest = format!("sha256:{:0>64}", uuid::Uuid::now_v7().simple());
    let facts_version: i64 = sqlx::query_scalar(
        "INSERT INTO artefact (id, digest) VALUES ($1, $2) RETURNING facts_version",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(digest)
    .fetch_one(&pool().await)
    .await
    .expect("the schema holds artefacts");
    assert_eq!(facts_version, 0);
}

#[tokio::test]
async fn a_declared_repository_is_listed_by_its_id_and_name() {
    let repositories = PostgresRepositories::new(pool().await);
    let repository = Repository::local(unique_name(), Ecosystem::Oci);
    repositories.create(&repository).await.unwrap();
    let declared = repositories.declared().await.unwrap();
    assert!(declared.contains(&(repository.id(), repository.name().clone())));
}

#[tokio::test]
async fn a_repository_reached_below_a_declared_one_is_not_listed_as_declared() {
    let repositories = PostgresRepositories::new(pool().await);
    let declaring = Repository::local(unique_name(), Ecosystem::Oci);
    let below = Repository::local(
        format!("{}/library/alpine", declaring.name())
            .parse()
            .unwrap(),
        Ecosystem::Oci,
    )
    .below(&declaring);
    repositories.create(&declaring).await.unwrap();
    repositories.create(&below).await.unwrap();
    let declared = repositories.declared().await.unwrap();
    assert!(!declared.iter().any(|(id, _)| *id == below.id()));
}

#[tokio::test]
async fn a_declared_repository_is_listed_whole_with_its_rules() {
    let repositories = PostgresRepositories::new(pool().await);
    let repository = Repository::local(unique_name(), Ecosystem::Oci).with_rules(RepositoryRules {
        is_immutable: true,
        keep_days: Some(30),
        keep_last: Some(5),
        quota: Some(1 << 30),
        enforcement: Some(true),
    });
    repositories.create(&repository).await.unwrap();

    let listed = repositories.listed().await.unwrap();

    assert!(listed.contains(&repository));
}

#[tokio::test]
async fn a_repository_reached_below_a_declared_one_is_not_listed() {
    let repositories = PostgresRepositories::new(pool().await);
    let declaring = Repository::local(unique_name(), Ecosystem::Oci);
    let below = Repository::local(
        format!("{}/library/alpine", declaring.name())
            .parse()
            .unwrap(),
        Ecosystem::Oci,
    )
    .below(&declaring);
    repositories.create(&declaring).await.unwrap();
    repositories.create(&below).await.unwrap();

    let listed = repositories.listed().await.unwrap();

    assert!(
        !listed
            .iter()
            .any(|repository| repository.id() == below.id())
    );
}

#[tokio::test]
async fn a_repository_enforces_policy_once_enforcement_is_enabled() {
    let repositories = PostgresRepositories::new(pool().await);
    let repository = Repository::local(unique_name(), Ecosystem::Oci);
    repositories.create(&repository).await.unwrap();

    repositories
        .enable_enforcement(repository.name())
        .await
        .unwrap();

    let found = repositories.find(repository.name()).await.unwrap();
    assert!(found.expect("kept").is_enforcement_enabled());
}

/// How many times the outbox says `repository` began enforcing policy.
async fn published_enforcing(pool: &PgPool, repository: &RepositoryName) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE topic = $1 AND payload->>'repository' = $2",
    )
    .bind(ENFORCEMENT_ENABLED)
    .bind(repository.to_string())
    .fetch_one(pool)
    .await
    .expect("the outbox is readable")
}

#[tokio::test]
async fn enabling_enforcement_publishes_that_the_repository_enforces_policy() {
    let pool = pool().await;
    let repositories = PostgresRepositories::new(pool.clone());
    let repository = Repository::local(unique_name(), Ecosystem::Oci);
    repositories.create(&repository).await.unwrap();

    repositories
        .enable_enforcement(repository.name())
        .await
        .unwrap();

    assert_eq!(published_enforcing(&pool, repository.name()).await, 1);
}

#[tokio::test]
async fn enabling_enforcement_again_publishes_nothing_more() {
    let pool = pool().await;
    let repositories = PostgresRepositories::new(pool.clone());
    let repository = Repository::local(unique_name(), Ecosystem::Oci);
    repositories.create(&repository).await.unwrap();
    repositories
        .enable_enforcement(repository.name())
        .await
        .unwrap();

    repositories
        .enable_enforcement(repository.name())
        .await
        .unwrap();

    assert_eq!(published_enforcing(&pool, repository.name()).await, 1);
}

#[tokio::test]
async fn disabling_enforcement_publishes_nothing() {
    let pool = pool().await;
    let repositories = PostgresRepositories::new(pool.clone());
    let repository = Repository::local(unique_name(), Ecosystem::Oci);
    repositories.create(&repository).await.unwrap();

    repositories
        .disable_enforcement(repository.name())
        .await
        .unwrap();

    assert_eq!(published_enforcing(&pool, repository.name()).await, 0);
}

#[tokio::test]
async fn a_retired_repository_is_kept_as_it_was_and_found_retired() {
    let repositories = PostgresRepositories::new(pool().await);
    let repository = Repository::local(unique_name(), Ecosystem::Oci);
    repositories.create(&repository).await.unwrap();

    repositories.retire(repository.name()).await.unwrap();

    let found = repositories.find(repository.name()).await.unwrap();
    assert_eq!(found, Some(repository.with_retirement(true)));
}

#[tokio::test]
async fn a_repository_reached_below_a_retired_one_is_retired_with_it() {
    let repositories = PostgresRepositories::new(pool().await);
    let declaring = Repository::local(unique_name(), Ecosystem::Oci);
    let below = Repository::local(
        format!("{}/library/alpine", declaring.name())
            .parse()
            .unwrap(),
        Ecosystem::Oci,
    )
    .below(&declaring);
    repositories.create(&declaring).await.unwrap();
    repositories.create(&below).await.unwrap();

    repositories.retire(declaring.name()).await.unwrap();

    let found = repositories
        .find(below.name())
        .await
        .unwrap()
        .expect("kept");
    assert!(found.is_retired());
}

#[tokio::test]
async fn a_retired_repository_declared_again_is_back_in_service() {
    let repositories = PostgresRepositories::new(pool().await);
    let repository = Repository::local(unique_name(), Ecosystem::Oci);
    repositories.create(&repository).await.unwrap();
    repositories.retire(repository.name()).await.unwrap();

    repositories.unretire(repository.name()).await.unwrap();

    let found = repositories.find(repository.name()).await.unwrap();
    assert_eq!(found, Some(repository));
}
