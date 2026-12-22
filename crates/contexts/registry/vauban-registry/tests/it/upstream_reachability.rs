//! A remote's upstream is recorded reached or unreachable only when that changes, never once per
//! pull.

use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_ecosystem::contract::Ecosystem;
use vauban_registry::application::port::Repositories;
use vauban_registry::domain::{Repository, UpstreamOutcome, UpstreamStanding};
use vauban_registry::infrastructure::postgres::PostgresRepositories;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn remote(repositories: &PostgresRepositories) -> Repository {
    let name = format!("test/{}", uuid::Uuid::now_v7().simple())
        .parse()
        .expect("a repository name");
    let upstream = "registry-1.docker.io/library".parse().expect("an upstream");
    let repository = Repository::remote(name, Ecosystem::Oci, upstream);
    repositories.create(&repository).await.unwrap();
    repository
}

/// When the upstream was last reached, and when it last failed.
async fn recorded(
    pool: &PgPool,
    repository: &Repository,
) -> (Option<OffsetDateTime>, Option<OffsetDateTime>) {
    sqlx::query_as("SELECT upstream_reached_at, upstream_failed_at FROM repository WHERE id = $1")
        .bind(repository.id().as_uuid())
        .fetch_one(pool)
        .await
        .expect("the repository is readable")
}

async fn observe(
    repositories: &PostgresRepositories,
    repository: &Repository,
    outcome: UpstreamOutcome,
) {
    repositories
        .record_upstream(repository.authority(), outcome)
        .await
        .expect("the outcome is recorded");
}

#[tokio::test]
async fn a_run_of_successes_writes_nothing_after_the_first() {
    let pool = pool().await;
    let repositories = PostgresRepositories::new(pool.clone());
    let repository = remote(&repositories).await;
    observe(&repositories, &repository, UpstreamOutcome::Reached).await;
    let first = recorded(&pool, &repository).await;

    observe(&repositories, &repository, UpstreamOutcome::Reached).await;

    assert_eq!(recorded(&pool, &repository).await, first);
}

#[tokio::test]
async fn a_failure_after_a_success_is_recorded_once() {
    let pool = pool().await;
    let repositories = PostgresRepositories::new(pool.clone());
    let repository = remote(&repositories).await;
    observe(&repositories, &repository, UpstreamOutcome::Reached).await;
    observe(&repositories, &repository, UpstreamOutcome::Failed).await;
    let failed = recorded(&pool, &repository).await;

    observe(&repositories, &repository, UpstreamOutcome::Failed).await;

    assert!(failed.1.is_some());
    assert_eq!(recorded(&pool, &repository).await, failed);
}

#[tokio::test]
async fn a_success_after_a_failure_is_recorded() {
    let pool = pool().await;
    let repositories = PostgresRepositories::new(pool.clone());
    let repository = remote(&repositories).await;
    observe(&repositories, &repository, UpstreamOutcome::Failed).await;
    let (_, failed_at) = recorded(&pool, &repository).await;

    observe(&repositories, &repository, UpstreamOutcome::Reached).await;

    let (reached_at, still_failed_at) = recorded(&pool, &repository).await;
    assert_eq!(still_failed_at, failed_at);
    assert!(reached_at > failed_at);
}

#[tokio::test]
async fn two_replicas_seeing_the_same_failure_record_it_once() {
    let pool = pool().await;
    let one = PostgresRepositories::new(pool.clone());
    let another = PostgresRepositories::new(self::pool().await);
    let repository = remote(&one).await;
    observe(&one, &repository, UpstreamOutcome::Reached).await;
    observe(&one, &repository, UpstreamOutcome::Failed).await;
    let failed = recorded(&pool, &repository).await;

    observe(&another, &repository, UpstreamOutcome::Failed).await;

    assert_eq!(recorded(&pool, &repository).await, failed);
}

#[tokio::test]
async fn two_replicas_racing_the_same_failure_leave_the_upstream_failed() {
    let pool = pool().await;
    let one = PostgresRepositories::new(pool.clone());
    let another = PostgresRepositories::new(self::pool().await);
    let repository = remote(&one).await;
    observe(&one, &repository, UpstreamOutcome::Reached).await;

    tokio::join!(
        observe(&one, &repository, UpstreamOutcome::Failed),
        observe(&another, &repository, UpstreamOutcome::Failed),
    );

    let (reached_at, failed_at) = recorded(&pool, &repository).await;
    assert!(failed_at > reached_at);
}

#[tokio::test]
async fn a_remote_never_asked_has_no_standing_yet() {
    let repositories = PostgresRepositories::new(pool().await);
    let repository = remote(&repositories).await;

    let standing = repositories.upstream_standing(repository.id()).await;

    assert_eq!(standing.unwrap(), UpstreamStanding::Unasked);
}

#[tokio::test]
async fn a_remote_whose_upstream_answered_last_is_reachable() {
    let pool = pool().await;
    let repositories = PostgresRepositories::new(pool.clone());
    let repository = remote(&repositories).await;
    observe(&repositories, &repository, UpstreamOutcome::Reached).await;
    let (reached, _) = recorded(&pool, &repository).await;

    let standing = repositories.upstream_standing(repository.id()).await;

    assert_eq!(
        standing.unwrap(),
        UpstreamStanding::Reachable {
            since: reached.expect("recorded")
        }
    );
}

#[tokio::test]
async fn a_remote_whose_upstream_failed_last_serves_from_cache() {
    let pool = pool().await;
    let repositories = PostgresRepositories::new(pool.clone());
    let repository = remote(&repositories).await;
    observe(&repositories, &repository, UpstreamOutcome::Reached).await;
    observe(&repositories, &repository, UpstreamOutcome::Failed).await;
    let (_, failed) = recorded(&pool, &repository).await;

    let standing = repositories.upstream_standing(repository.id()).await;

    assert_eq!(
        standing.unwrap(),
        UpstreamStanding::ServingFromCache {
            since: failed.expect("recorded")
        }
    );
}

#[tokio::test]
async fn the_standing_of_every_remote_is_read_at_once() {
    let repositories = PostgresRepositories::new(pool().await);
    let reached = remote(&repositories).await;
    observe(&repositories, &reached, UpstreamOutcome::Reached).await;
    let failed = remote(&repositories).await;
    observe(&repositories, &failed, UpstreamOutcome::Failed).await;
    let unasked = remote(&repositories).await;

    let standings = repositories.upstream_standings().await.unwrap();

    for repository in [reached, failed, unasked] {
        let alone = repositories.upstream_standing(repository.id()).await;
        assert_eq!(standings.get(&repository.id()), Some(&alone.unwrap()));
    }
}

#[tokio::test]
async fn a_repository_that_is_no_remote_has_no_standing() {
    let repositories = PostgresRepositories::new(pool().await);
    let name = format!("test/{}", uuid::Uuid::now_v7().simple());
    let local = Repository::local(name.parse().unwrap(), Ecosystem::Oci);
    repositories.create(&local).await.unwrap();

    let standings = repositories.upstream_standings().await.unwrap();

    assert_eq!(standings.get(&local.id()), None);
}
