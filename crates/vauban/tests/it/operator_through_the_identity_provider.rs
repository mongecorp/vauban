//! An install whose operator signs in through the identity provider alone, and holds no password.

use std::process::{Command, Stdio};

use sqlx::PgPool;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn database() -> (String, PgPool) {
    let database = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    let pool = PgPool::connect(&database)
        .await
        .expect("the migrated database `just up` starts");
    (database, pool)
}

fn serve_naming(database: &str, operator: &str) -> Command {
    let mut serve = Command::new(env!("CARGO_BIN_EXE_vauban"));
    serve
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env("DATABASE_URL", database)
        .env("VAUBAN_BOOTSTRAP_PRINCIPAL", operator)
        .env_remove("VAUBAN_BOOTSTRAP_PASSWORD")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    serve
}

#[tokio::test]
async fn serve_starts_and_has_an_operator_holding_no_password_administer_the_install() {
    let (database, pool) = database().await;
    let name = format!("operator-{}", uuid::Uuid::now_v7().simple());
    let operator = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO principal (id, name) VALUES ($1, $2)")
        .bind(operator)
        .bind(&name)
        .execute(&pool)
        .await
        .unwrap();

    let mut serve = serve_naming(&database, &name)
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    crate::announced::listening(&mut serve);
    serve.kill().expect("serve stops");
    let _ = serve.wait();

    let administers: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM permission_grant
          WHERE principal_id = $1 AND action = 'administer' AND repository IS NULL)",
    )
    .bind(operator)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(administers);
}

#[tokio::test]
async fn serve_stops_naming_the_setting_when_nobody_holds_the_operator_s_name() {
    let (database, _) = database().await;
    let name = format!("nobody-{}", uuid::Uuid::now_v7().simple());

    let ended = serve_naming(&database, &name)
        .output()
        .expect("the vauban binary cargo built for this test runs");

    assert!(!ended.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ended.stderr).trim_end(),
        format!(
            "Error: VAUBAN_BOOTSTRAP_PRINCIPAL names `{name}`, an account nobody holds: this person \
             signs in first, with the setting left out until then, or VAUBAN_BOOTSTRAP_PASSWORD \
             creates the account"
        )
    );
    let printed = String::from_utf8_lossy(&ended.stdout);
    assert!(!printed.contains(&name), "{printed}");
}
