//! A claim that fails leaves its connection as it was: the next to borrow it plans as anyone does.

use std::time::Duration;

use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use vauban_outbox::{Handler, Handling, Worker};

use crate::own_database::OwnDatabase;

struct Taking;

impl Handler for Taking {
    fn handle<'a>(&'a self, _: &'a Value) -> Handling<'a> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn how_a_failed_claim_is_planned_stays_out_of_the_connection_it_was_made_on() {
    let database = OwnDatabase::migrated().await;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&database.app_url())
        .await
        .expect("the spec's own database");
    database
        .as_superuser("REVOKE UPDATE ON vauban.outbox_delivery FROM vauban_app")
        .await;
    let worker = Worker::new(pool.clone(), Duration::from_secs(60)).subscribe(
        "test.claimed",
        "composition",
        Taking,
    );

    let claimed = worker.deliver_next().await;

    let settings: Vec<String> = sqlx::query_scalar(
        "SELECT current_setting(name)
         FROM unnest(ARRAY['plan_cache_mode', 'enable_nestloop', 'enable_sort']) AS name",
    )
    .fetch_all(&pool)
    .await
    .expect("the connection is usable");
    assert!(claimed.is_err());
    assert_eq!(settings, ["auto", "on", "on"]);
}
