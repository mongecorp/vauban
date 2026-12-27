//! An install whose operator's own access an administrator has ended.

use std::process::{Command, Stdio};

use sqlx::PgPool;

use crate::shown_on_failure::shown_on_failure;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

#[tokio::test]
async fn serve_starts_and_leaves_an_operator_s_access_ended() {
    let database = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    let pool = PgPool::connect(&database)
        .await
        .expect("the migrated database `just up` starts");
    let name = format!("operator-{}", uuid::Uuid::now_v7().simple());
    sqlx::query("INSERT INTO principal (id, name, state) VALUES ($1, $2, 'ended')")
        .bind(uuid::Uuid::now_v7())
        .bind(&name)
        .execute(&pool)
        .await
        .unwrap();

    let mut serve = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env("DATABASE_URL", &database)
        .env("VAUBAN_BOOTSTRAP_PRINCIPAL", &name)
        .env("VAUBAN_BOOTSTRAP_PASSWORD", "correct horse battery staple")
        .stdout(Stdio::piped())
        .stderr(shown_on_failure())
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    crate::announced::listening(&mut serve);
    serve.kill().expect("serve stops");
    let _ = serve.wait();

    let state: String = sqlx::query_scalar("SELECT state FROM principal WHERE name = $1")
        .bind(&name)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(state, "ended");
}
