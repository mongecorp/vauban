//! Verdicts judged before waivers were bound to the authority that granted them are left behind,
//! where a live waiver reached beyond that authority. Each test applies the migration to waivers
//! of its own, in a transaction it never commits.

use sqlx::{PgConnection, PgPool};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const BOUND_TO_THEIR_AUTHORITY: &str =
    include_str!("../../../../migrations/20261215100000_waivers_bound_to_their_authority.sql");

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url).await.expect("the migrated database")
}

/// Waivers and a waiver set of this transaction's own, at version 7, with no waiver yet.
async fn waivers_of_its_own(transaction: &mut PgConnection) {
    sqlx::raw_sql(
        "CREATE TEMPORARY TABLE waiver (LIKE waiver INCLUDING ALL) ON COMMIT DROP;
         CREATE TEMPORARY TABLE waiver_set (LIKE waiver_set INCLUDING ALL) ON COMMIT DROP;
         INSERT INTO waiver_set (version) VALUES (7);",
    )
    .execute(transaction)
    .await
    .expect("this test's own waivers");
}

/// A live component waiver, which covered the component under every authority.
async fn a_component_waiver(transaction: &mut PgConnection) {
    sqlx::raw_sql(
        "INSERT INTO waiver (id, advisory, scope, component, authority, justification,
                             granted_by, granted_at, expires_at)
         VALUES (gen_random_uuid(), 'CVE-2026-1234', 'component', 'pkg:npm/waived@1.0.0',
                 gen_random_uuid(), 'Not reachable', gen_random_uuid(),
                 now() - interval '1 day', now() + interval '7 days')",
    )
    .execute(transaction)
    .await
    .expect("the waiver is kept");
}

async fn bound_to_their_authority(transaction: &mut PgConnection) {
    sqlx::raw_sql(BOUND_TO_THEIR_AUTHORITY)
        .execute(transaction)
        .await
        .expect("the migration applies again");
}

async fn waiver_set_version(transaction: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT coalesce(max(version), 0) FROM waiver_set")
        .fetch_one(transaction)
        .await
        .expect("the waiver set is readable")
}

#[tokio::test]
async fn verdicts_judged_before_are_left_behind_where_a_live_waiver_reached_beyond_its_authority() {
    let pool = pool().await;
    let mut transaction = pool.begin().await.expect("a transaction opens");
    waivers_of_its_own(&mut transaction).await;
    a_component_waiver(&mut transaction).await;

    bound_to_their_authority(&mut transaction).await;

    assert_eq!(waiver_set_version(&mut transaction).await, 8);
}

#[tokio::test]
async fn verdicts_stay_served_when_no_live_waiver_reached_beyond_its_authority() {
    let pool = pool().await;
    let mut transaction = pool.begin().await.expect("a transaction opens");
    waivers_of_its_own(&mut transaction).await;

    bound_to_their_authority(&mut transaction).await;

    assert_eq!(waiver_set_version(&mut transaction).await, 7);
}
