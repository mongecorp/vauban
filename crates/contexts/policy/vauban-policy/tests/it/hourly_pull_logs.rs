//! The pulls each replica served without a verdict, or refused because policy could not be asked,
//! written down by the hour, and the day of them the overview reads across every replica.

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_policy::application::port::HourlyPullLog;
use vauban_policy::contract::{UnavailablePullActivity, UnevaluatedPullActivity};
use vauban_policy::infrastructure::postgres::{PostgresUnavailablePulls, PostgresUnevaluatedPulls};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

/// Taken by each test here, so no other one writes between its two reads.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn log() -> PostgresUnevaluatedPulls {
    PostgresUnevaluatedPulls::new(pool().await)
}

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// An hour no other test writes: one in the future, unique to the call.
fn an_hour_of_its_own() -> OffsetDateTime {
    let offset = i64::try_from(Uuid::now_v7().as_u128() % 1_000_000).expect("it fits");
    let hour = OffsetDateTime::now_utc()
        .replace_minute(0)
        .and_then(|at| at.replace_second(0));
    hour.and_then(|at| at.replace_nanosecond(0))
        .expect("an hour")
        + Duration::hours(1000 + offset)
}

async fn since(log: &PostgresUnevaluatedPulls, moment: OffsetDateTime) -> u64 {
    log.unevaluated_since(moment)
        .await
        .expect("the pulls are readable")
}

#[tokio::test]
async fn adds_up_the_hours_every_replica_wrote_since_a_moment() {
    let _turn = TURN.lock().await;
    let log = log().await;
    let hour = an_hour_of_its_own();

    log.keep(Uuid::now_v7(), &[(hour, 2)]).await.expect("kept");
    log.keep(Uuid::now_v7(), &[(hour, 3)]).await.expect("kept");

    assert_eq!(
        since(&log, hour).await - since(&log, hour + Duration::hours(1)).await,
        5
    );
}

#[tokio::test]
async fn an_hour_a_replica_writes_again_holds_its_latest_count() {
    let _turn = TURN.lock().await;
    let log = log().await;
    let (replica, hour) = (Uuid::now_v7(), an_hour_of_its_own());

    log.keep(replica, &[(hour, 2)]).await.expect("kept");
    log.keep(replica, &[(hour, 3)]).await.expect("kept");
    log.keep(replica, &[(hour, 3)]).await.expect("kept");

    assert_eq!(
        since(&log, hour).await - since(&log, hour + Duration::hours(1)).await,
        3
    );
}

#[tokio::test]
async fn forgets_the_hours_older_than_a_moment_and_keeps_the_rest() {
    let _turn = TURN.lock().await;
    let log = log().await;
    let replica = Uuid::now_v7();
    let (old, recent) = (
        an_hour_of_its_own() - Duration::hours(3_000_000),
        an_hour_of_its_own(),
    );
    log.keep(replica, &[(old, 4), (recent, 1)])
        .await
        .expect("kept");

    log.forget_before(recent - Duration::days(7))
        .await
        .expect("the old hours are forgotten");

    assert_eq!(
        (
            since(&log, old).await - since(&log, old + Duration::hours(1)).await,
            since(&log, recent).await - since(&log, recent + Duration::hours(1)).await
        ),
        (0, 1)
    );
}

#[tokio::test]
async fn names_the_first_hour_any_replica_served_a_pull_without_a_verdict_since_a_moment() {
    let _turn = TURN.lock().await;
    let log = log().await;
    let hour = an_hour_of_its_own();
    log.keep(Uuid::now_v7(), &[(hour + Duration::hours(2), 1)])
        .await
        .expect("kept");
    log.keep(Uuid::now_v7(), &[(hour, 3)]).await.expect("kept");

    assert_eq!(
        log.first_unevaluated_since(hour)
            .await
            .expect("the pulls are readable"),
        Some(hour)
    );
}

#[tokio::test]
async fn names_no_first_hour_when_none_was_served_without_a_verdict_since_a_moment() {
    let _turn = TURN.lock().await;
    let log = log().await;

    assert_eq!(
        log.first_unevaluated_since(an_hour_of_its_own() + Duration::days(100_000))
            .await
            .expect("the pulls are readable"),
        None
    );
}

#[tokio::test]
async fn keeps_the_pulls_refused_as_unavailable_apart_from_those_served_without_a_verdict() {
    let _turn = TURN.lock().await;
    let pool = pool().await;
    let (unavailable, unevaluated) = (
        PostgresUnavailablePulls::new(pool.clone()),
        PostgresUnevaluatedPulls::new(pool),
    );
    let hour = an_hour_of_its_own();
    let next = hour + Duration::hours(1);

    unavailable
        .keep(Uuid::now_v7(), &[(hour, 2)])
        .await
        .expect("kept");
    unavailable
        .keep(Uuid::now_v7(), &[(hour, 3)])
        .await
        .expect("kept");

    let refused = async |moment| {
        let refused = unavailable.unavailable_since(moment).await;
        refused.expect("the pulls are readable")
    };
    let first = unavailable.first_unavailable_since(hour).await;
    assert_eq!(
        (
            refused(hour).await - refused(next).await,
            since(&unevaluated, hour).await - since(&unevaluated, next).await,
            first.expect("the pulls are readable")
        ),
        (5, 0, Some(hour))
    );
}
