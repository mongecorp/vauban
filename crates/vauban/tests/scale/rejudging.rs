//! After a waiver change, what a repository that enforces policy holds is judged again within its
//! budget on the generated corpus: how long pulls there go unevaluated.

use std::process::{Child, Command};
use std::time::{Duration, Instant};

use sqlx::PgPool;

use crate::corpus::generated;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const REJUDGING_BUDGET: Duration = Duration::from_secs(15 * 60);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let _ = self.0.wait();
    }
}

fn setting(variable: &str, default: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| default.to_owned())
}

async fn connected(url: String) -> PgPool {
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn published(app: &PgPool) {
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload)
         VALUES (gen_random_uuid(), 'verdict_inputs.changed',
                 '{\"input\": \"waiver_set\", \"version\": 1}')",
    )
    .execute(app)
    .await
    .expect("the change is published");
}

/// How long `work`, already running, takes to judge every page of a published change.
async fn judged_again(app: &PgPool, budget: Duration) -> Duration {
    published(app).await;
    let started = Instant::now();
    while has_a_page_waiting(app).await && started.elapsed() < budget {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    started.elapsed()
}

async fn has_a_page_waiting(app: &PgPool) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM outbox WHERE topic = 'verdict_inputs.changed')",
    )
    .fetch_one(app)
    .await
    .expect("the outbox is readable")
}

#[tokio::test]
async fn a_waiver_change_is_judged_again_across_what_enforcing_repositories_hold_within_its_budget()
{
    let migration = connected(setting("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION)).await;
    generated(&migration).await;
    let app = connected(setting("DATABASE_URL", APP)).await;
    sqlx::query(
        "UPDATE repository SET is_enforcement_enabled = true WHERE name = 'scale/released'",
    )
    .execute(&app)
    .await
    .expect("the released repository enforces policy");
    let _work = Running(
        Command::new(env!("CARGO_BIN_EXE_vauban"))
            .arg("work")
            .env("VAUBAN_LISTEN", "127.0.0.1:0")
            .env("DATABASE_URL", setting("DATABASE_URL", APP))
            .spawn()
            .expect("vauban work starts"),
    );

    let took = judged_again(&app, REJUDGING_BUDGET).await;
    let cached = judged_again(&app, REJUDGING_BUDGET).await;

    let judged: i64 =
        sqlx::query_scalar("SELECT count(*) FROM verdict WHERE repository = 'scale/released'")
            .fetch_one(&app)
            .await
            .expect("the verdicts are readable");
    eprintln!(
        "re-judged {judged} held artefacts in {took:?}, then again from the cache in {cached:?}"
    );

    assert!(took < REJUDGING_BUDGET, "the re-judging took {took:?}");
}
