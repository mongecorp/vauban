//! After a waiver or policy change, `vauban work` judges again what repositories that enforce
//! policy hold, and judging it again once more changes nothing.

use std::process::{Child, Command};
use std::time::{Duration, Instant};

use sqlx::PgPool;
use uuid::Uuid;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const JUDGED_WITHIN: Duration = Duration::from_secs(60);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let _ = self.0.wait();
    }
}

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned())
}

async fn pool() -> PgPool {
    PgPool::connect(&database_url())
        .await
        .expect("the migrated database")
}

fn start_work() -> Running {
    Running(
        Command::new(env!("CARGO_BIN_EXE_vauban"))
            .arg("work")
            .env("VAUBAN_LISTEN", "127.0.0.1:0")
            .env("DATABASE_URL", database_url())
            .spawn()
            .expect("the vauban binary starts"),
    )
}

/// An artefact held by a repository of its own that enforces policy, named to come first in
/// the order holdings are judged in.
async fn held_where_policy_is_enforced(pool: &PgPool) -> (String, String) {
    let repository = format!("0rejudged/{}", Uuid::now_v7().simple());
    let digest = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    let (repository_id, artefact_id) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, is_enforcement_enabled)
         VALUES ($1, $2, 'local', 'oci', false, true)",
    )
    .bind(repository_id)
    .bind(&repository)
    .execute(pool)
    .await
    .expect("the repository is kept");
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(artefact_id)
        .bind(&digest)
        .execute(pool)
        .await
        .expect("the artefact is kept");
    sqlx::query(
        "INSERT INTO manifest (repository_id, artefact_id, media_type)
         VALUES ($1, $2, 'application/vnd.oci.image.manifest.v1+json')",
    )
    .bind(repository_id)
    .bind(artefact_id)
    .execute(pool)
    .await
    .expect("the manifest is kept");
    (repository, digest)
}

/// That the waiver set changed, due before any other test's event; answers the event's id.
async fn waivers_changed(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, 'verdict_inputs.changed', '{\"input\": \"waiver_set\", \"version\": 1}',
                 '-infinity')",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("the event is enqueued");
    id
}

/// The verdicts kept for `digest` in `repository`, by state, once one is, or none in time.
async fn verdicts_once_judged(pool: &PgPool, repository: &str, digest: &str) -> Vec<String> {
    let started = Instant::now();
    loop {
        let verdicts: Vec<String> = sqlx::query_scalar(
            "SELECT state FROM verdict WHERE repository = $1 AND artefact_digest = $2",
        )
        .bind(repository)
        .bind(digest)
        .fetch_all(pool)
        .await
        .expect("the verdicts are readable");
        if !verdicts.is_empty() || started.elapsed() > JUDGED_WITHIN {
            return verdicts;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Whether the event left the outbox, handled by every subscriber, in time.
async fn is_delivered(pool: &PgPool, event: Uuid) -> bool {
    let started = Instant::now();
    while started.elapsed() < JUDGED_WITHIN {
        let waiting: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM outbox WHERE id = $1)")
                .bind(event)
                .fetch_one(pool)
                .await
                .expect("the outbox is readable");
        if !waiting {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}

#[tokio::test]
async fn work_judges_again_what_an_enforcing_repository_holds_once_the_waivers_change() {
    let pool = pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    waivers_changed(&pool).await;
    let _work = start_work();

    let verdicts = verdicts_once_judged(&pool, &repository, &digest).await;

    assert_eq!(verdicts, ["unevaluable"]);
}

#[tokio::test]
async fn a_page_delivered_twice_leaves_the_verdicts_as_they_were() {
    let pool = pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    waivers_changed(&pool).await;
    let _work = start_work();
    let judged = verdicts_once_judged(&pool, &repository, &digest).await;

    let replayed = waivers_changed(&pool).await;

    assert!(is_delivered(&pool, replayed).await);
    assert_eq!(
        verdicts_once_judged(&pool, &repository, &digest).await,
        judged
    );
}
