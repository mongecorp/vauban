//! Where the repository declaration is applied: by `vauban maintain --apply-declaration`, once per
//! deployment, and by `serve` at start only when it is handed one.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use sqlx::PgPool;
use uuid::Uuid;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const SIGNING_KEYS: &str = "declaration=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned())
}

async fn pool() -> PgPool {
    PgPool::connect(&database_url())
        .await
        .expect("the migrated database `just up` starts")
}

fn unique(prefix: &str) -> String {
    format!("{prefix}/{}", Uuid::now_v7().simple())
}

/// Whether a repository of that name is kept, and whether it is retired.
async fn standing(pool: &PgPool, name: &str) -> Option<bool> {
    sqlx::query_scalar("SELECT is_retired FROM repository WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await
        .expect("the repositories are readable")
}

async fn a_kept_repository(pool: &PgPool) -> String {
    let name = unique("kept");
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
         VALUES ($1, $2, 'local', 'oci', false)",
    )
    .bind(Uuid::now_v7())
    .bind(&name)
    .execute(pool)
    .await
    .expect("a repository is insertable");
    name
}

#[tokio::test]
async fn maintain_refuses_a_declaration_it_cannot_read_and_applies_none_of_it() {
    let pool = pool().await;
    let (readable, unreadable) = (unique("declared"), unique("declared"));

    let output = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["maintain", "--apply-declaration"])
        .env("DATABASE_URL", database_url())
        .env(
            "VAUBAN_REPOSITORIES",
            format!("{readable},{unreadable};no-such-rule"),
        )
        .output()
        .expect("vauban maintain runs");

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("no-such-rule"),
            standing(&pool, &readable).await
        ),
        (false, true, None),
        "{said}"
    );
}

#[tokio::test]
async fn serve_handed_no_declaration_retires_no_repository() {
    let pool = pool().await;
    let kept = a_kept_repository(&pool).await;

    let mut serve = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env("DATABASE_URL", database_url())
        .env("VAUBAN_OCI_ENABLED", "true")
        .env("VAUBAN_TOKEN_SIGNING_KEYS", SIGNING_KEYS)
        .env_remove("VAUBAN_REPOSITORIES")
        .stdout(Stdio::piped())
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    let mut announcement = String::new();
    BufReader::new(serve.stdout.take().expect("stdout is piped"))
        .read_line(&mut announcement)
        .expect("serve announces where it listens");
    serve.kill().expect("serve stops");
    let _ = serve.wait();

    assert_eq!(
        (
            announcement.contains("listening"),
            standing(&pool, &kept).await
        ),
        (true, Some(false)),
        "{announcement}"
    );
}

#[tokio::test]
async fn maintain_handed_no_declaration_applies_none_and_retires_no_repository() {
    let pool = pool().await;
    let kept = a_kept_repository(&pool).await;

    let output = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["maintain", "--apply-declaration"])
        .env("DATABASE_URL", database_url())
        .env("VAUBAN_REPOSITORIES", "")
        .output()
        .expect("vauban maintain runs");

    assert_eq!(
        (output.status.success(), standing(&pool, &kept).await),
        (true, Some(false)),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn maintain_fails_visibly_when_the_declaration_turns_a_kept_repository_into_another_kind() {
    let pool = pool().await;
    let kept = a_kept_repository(&pool).await;

    let output = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["maintain", "--apply-declaration"])
        .env("DATABASE_URL", database_url())
        .env(
            "VAUBAN_REPOSITORIES",
            format!("{kept}=https://registry.example"),
        )
        .output()
        .expect("vauban maintain runs");

    let kind: String = sqlx::query_scalar("SELECT kind FROM repository WHERE name = $1")
        .bind(&kept)
        .fetch_one(&pool)
        .await
        .expect("the repository is readable");
    assert_eq!(
        (output.status.success(), kind),
        (false, "local".to_owned()),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn maintain_repeats_no_credentials_when_part_of_them_reads_as_a_grant() {
    let pool = pool().await;
    let remote = unique("remote");

    let output = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["maintain", "--apply-declaration"])
        .env("DATABASE_URL", database_url())
        .env(
            "VAUBAN_REPOSITORIES",
            format!("{remote}=https://robot:hunter;read=x@registry.example"),
        )
        .output()
        .expect("vauban maintain runs");

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            ["robot", "hunter"].map(|piece| said.contains(piece)),
            standing(&pool, &remote).await
        ),
        (false, [false; 2], None),
        "{said}"
    );
}

#[tokio::test]
async fn maintain_refuses_credentials_in_an_upstream_saying_where_they_go_and_repeating_none() {
    let pool = pool().await;
    let remote = unique("remote");

    let output = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["maintain", "--apply-declaration"])
        .env("DATABASE_URL", database_url())
        .env(
            "VAUBAN_REPOSITORIES",
            format!("{remote}=https://robot:hunter;two,three@registry.example"),
        )
        .output()
        .expect("vauban maintain runs");

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            said.contains("the file VAUBAN_UPSTREAM_CREDENTIALS names"),
            ["robot", "hunter", "two", "three"].map(|piece| said.contains(piece)),
            standing(&pool, &remote).await
        ),
        (true, [false; 4], None),
        "{said}"
    );
}
