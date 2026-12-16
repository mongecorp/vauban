//! A budgeted process stopped once it outlasts its budget, with the database sessions it left
//! running, so the next budget starts from a quiet database.

use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

use sqlx::PgPool;

/// The application name a budgeted process connects under, so its sessions can be found and ended.
pub const BUDGETED: &str = "vauban-scale-budget";

/// How `command` exited and how long it took, or `None` once it outlasted `budget`: it is then
/// killed, and the sessions it opened as the roles of `pools` are ended.
pub async fn finished_within(
    mut command: Command,
    budget: Duration,
    pools: &[&PgPool],
) -> Option<(ExitStatus, Duration)> {
    let started = Instant::now();
    let mut child = command
        .env("PGAPPNAME", BUDGETED)
        .spawn()
        .expect("the budgeted process starts");
    while started.elapsed() < budget {
        if let Some(status) = child.try_wait().expect("the budgeted process is waited on") {
            let took = started.elapsed();
            eprintln!("budget: finished in {took:?}, within {budget:?}");
            return Some((status, took));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    eprintln!("budget: stopped at {budget:?}, still running");
    for pool in pools {
        ended(pool).await;
    }
    None
}

/// Ends the budgeted sessions of the role `pool` connects as, waiting a minute for each to go.
async fn ended(pool: &PgPool) {
    sqlx::query(
        "SELECT pg_terminate_backend(pid, 60000) FROM pg_stat_activity
         WHERE application_name = $1 AND usename = current_user",
    )
    .bind(BUDGETED)
    .execute(pool)
    .await
    .expect("the budgeted sessions are ended");
}

#[cfg(test)]
mod tests {
    use super::*;

    use sqlx::ConnectOptions;
    use sqlx::postgres::PgConnectOptions;

    const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

    fn app_url() -> String {
        std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned())
    }

    async fn app() -> PgPool {
        PgPool::connect(&app_url())
            .await
            .expect("the migrated database `just up` starts")
    }

    fn sleeping(seconds: u32) -> Command {
        let mut command = Command::new("sleep");
        command.arg(seconds.to_string());
        command
    }

    /// A session under the budgeted application name, busy for ten minutes.
    async fn a_budgeted_session_left_running() {
        let mut session = app_url()
            .parse::<PgConnectOptions>()
            .expect("the database URL parses")
            .application_name(BUDGETED)
            .connect()
            .await
            .expect("a budgeted session connects");
        tokio::spawn(async move {
            let _ = sqlx::query("SELECT pg_sleep(600)")
                .execute(&mut session)
                .await;
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    async fn budgeted_sessions(app: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE application_name = $1")
            .bind(BUDGETED)
            .fetch_one(app)
            .await
            .expect("the sessions are readable")
    }

    #[tokio::test]
    async fn a_process_that_finishes_within_its_budget_says_how_it_exited() {
        let app = app().await;

        let finished = finished_within(sleeping(0), Duration::from_secs(10), &[&app]).await;

        assert!(finished.is_some_and(|(status, _)| status.success()));
    }

    #[tokio::test]
    async fn a_process_that_outlasts_its_budget_is_stopped_at_its_budget() {
        let app = app().await;
        let started = Instant::now();

        let finished = finished_within(sleeping(600), Duration::from_secs(1), &[&app]).await;

        assert!(finished.is_none());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn the_sessions_a_stopped_process_left_running_are_ended() {
        let app = app().await;
        a_budgeted_session_left_running().await;

        finished_within(sleeping(600), Duration::from_secs(1), &[&app]).await;

        assert_eq!(budgeted_sessions(&app).await, 0);
    }
}
