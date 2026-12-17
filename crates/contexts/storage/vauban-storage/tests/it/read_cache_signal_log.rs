//! The read cache's signals each replica writes down by the hour, kept in PostgreSQL.

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_storage::application::CacheSignals;
use vauban_storage::application::port::{CacheSignalActivity, CacheSignalLog};
use vauban_storage::infrastructure::PostgresCacheSignals;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn an_hour() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_minute(0)
        .and_then(|at| at.replace_second(0))
        .and_then(|at| at.replace_nanosecond(0))
        .expect("an hour")
}

fn signals(hits: u64, evictions: u64, bypasses: u64) -> CacheSignals {
    CacheSignals {
        hits,
        evictions,
        bypasses,
    }
}

async fn written(pool: &PgPool, replica: Uuid) -> Vec<(OffsetDateTime, i64, i64, i64)> {
    sqlx::query_as(
        "SELECT hour, hits, evictions, bypasses FROM read_cache_signal
          WHERE replica = $1 ORDER BY hour",
    )
    .bind(replica)
    .fetch_all(pool)
    .await
    .expect("the signals are readable")
}

#[tokio::test]
async fn writes_each_hour_a_replica_holds() {
    let pool = pool().await;
    let (replica, hour) = (Uuid::now_v7(), an_hour());

    PostgresCacheSignals::new(pool.clone())
        .keep(replica, &[(hour, signals(5, 2, 1))])
        .await
        .expect("kept");

    assert_eq!(written(&pool, replica).await, vec![(hour, 5, 2, 1)]);
}

#[tokio::test]
async fn an_hour_a_replica_writes_again_holds_its_latest_signals() {
    let pool = pool().await;
    let log = PostgresCacheSignals::new(pool.clone());
    let (replica, hour) = (Uuid::now_v7(), an_hour());

    log.keep(replica, &[(hour, signals(2, 1, 0))])
        .await
        .expect("kept");
    log.keep(replica, &[(hour, signals(3, 1, 1))])
        .await
        .expect("kept");
    log.keep(replica, &[(hour, signals(3, 1, 1))])
        .await
        .expect("kept");

    assert_eq!(written(&pool, replica).await, vec![(hour, 3, 1, 1)]);
}

#[tokio::test]
async fn forgets_the_hours_older_than_a_moment_and_keeps_the_rest() {
    let pool = pool().await;
    let log = PostgresCacheSignals::new(pool.clone());
    let (replica, recent) = (Uuid::now_v7(), an_hour());
    let old = recent - Duration::days(30);
    log.keep(
        replica,
        &[(old, signals(4, 0, 0)), (recent, signals(1, 0, 0))],
    )
    .await
    .expect("kept");

    log.forget_before(recent - Duration::days(7))
        .await
        .expect("the old hours are forgotten");

    assert_eq!(written(&pool, replica).await, vec![(recent, 1, 0, 0)]);
}

#[tokio::test]
async fn adds_up_the_hours_every_replica_wrote_since_a_moment() {
    let pool = pool().await;
    let log = PostgresCacheSignals::new(pool.clone());
    let hour = an_hour() + Duration::days(400 + i64::from(Uuid::now_v7().as_u128() as u16));
    log.keep(Uuid::now_v7(), &[(hour, signals(2, 1, 0))])
        .await
        .expect("kept");
    log.keep(Uuid::now_v7(), &[(hour, signals(3, 0, 1))])
        .await
        .expect("kept");

    let since = log.signals_since(hour).await.expect("readable");
    let after = log
        .signals_since(hour + Duration::hours(1))
        .await
        .expect("readable");

    assert_eq!(
        (
            since.hits - after.hits,
            since.evictions - after.evictions,
            since.bypasses - after.bypasses
        ),
        (5, 1, 1)
    );
}
