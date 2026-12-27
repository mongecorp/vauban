//! Where the repository declaration is applied: by `vauban maintain --apply-declaration`, once per
//! deployment, and by `serve` at start only when it is handed one.

use std::process::{Command, Stdio};

use sqlx::PgPool;
use uuid::Uuid;
use vauban_identity::application::Principals;
use vauban_identity::infrastructure::postgres::PostgresPrincipals;

use crate::own_database::OwnDatabase;
use crate::shown_on_failure::shown_on_failure;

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
        .stderr(shown_on_failure())
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    crate::announced::listening(&mut serve);
    serve.kill().expect("serve stops");
    let _ = serve.wait();

    assert_eq!(standing(&pool, &kept).await, Some(false));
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
async fn maintain_says_which_repository_a_declaration_turns_into_another_kind_and_from_what() {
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

    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.trim_end().ends_with(&format!(
            "Error: `{kept}` is kept as a local repository and declared as a remote one"
        )),
        "{said}"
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

/// What `maintain --apply-declaration` says once it has applied `declaration` to `database`.
fn said_applying(database: &OwnDatabase, declaration: &str) -> String {
    let output = database
        .vauban("maintain")
        .arg("--apply-declaration")
        .env("VAUBAN_REPOSITORIES", declaration)
        .output()
        .expect("vauban maintain runs");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).expect("what it says is text")
}

#[tokio::test]
async fn maintain_names_the_repositories_it_declared() {
    let database = OwnDatabase::migrated().await;

    let said = said_applying(&database, "released;immutable,packages;ecosystem=npm");

    assert_eq!(said, "vauban: declared `released`, `packages`\n");
}

#[tokio::test]
async fn maintain_names_a_repository_it_retired_and_one_it_returned_to_service() {
    let database = OwnDatabase::migrated().await;
    said_applying(&database, "released");

    let retiring = said_applying(&database, "packages");
    let returning = said_applying(&database, "packages,released");

    assert_eq!(
        (retiring.as_str(), returning.as_str()),
        (
            "vauban: declared `packages`\n\
             vauban: retired `released`, which the declaration no longer names\n",
            "vauban: declared `packages`, `released`\n\
             vauban: returned `released` to service, which the declaration names again\n",
        )
    );
}

/// The version of the waiver set in force, which every verdict kept is found by.
async fn waiver_set_version(database: &OwnDatabase) -> i64 {
    sqlx::query_scalar("SELECT coalesce(max(version), 0) FROM waiver_set")
        .fetch_one(&database.pool().await)
        .await
        .expect("the waiver set is readable")
}

#[tokio::test]
async fn maintain_leaves_behind_the_verdicts_of_a_path_given_its_own_line_with_no_work_running() {
    let database = OwnDatabase::migrated().await;
    said_applying(&database, "dockerhub=registry.example");
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, upstream, declared_by)
         SELECT gen_random_uuid(), 'dockerhub/app', 'remote', 'oci', false,
                'https://registry.example/app', id
         FROM repository WHERE name = 'dockerhub'",
    )
    .execute(&database.pool().await)
    .await
    .expect("a path below the remote is kept");

    said_applying(
        &database,
        "dockerhub=registry.example,dockerhub/app=registry.example/app",
    );

    assert_eq!(waiver_set_version(&database).await, 1);
}

#[tokio::test]
async fn maintain_names_a_repository_it_retired_when_a_grant_then_fails() {
    let database = OwnDatabase::migrated().await;
    said_applying(&database, "released");
    database
        .as_superuser("REVOKE SELECT ON vauban.permission_grant FROM vauban_app")
        .await;

    let output = database
        .vauban("maintain")
        .arg("--apply-declaration")
        .env("VAUBAN_REPOSITORIES", "packages")
        .output()
        .expect("vauban maintain runs");

    let said = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        (
            output.status.success(),
            said.contains("vauban: retired `released`")
        ),
        (false, true),
        "{output:?}"
    );
}

/// Who joins `database` as the service account `name`, and what they may then read, by name.
async fn reads_on_arrival(database: &OwnDatabase, name: &str) -> Vec<String> {
    let pool = database.pool().await;
    let arrival = PostgresPrincipals::new(pool.clone())
        .create_service(&name.parse().expect("a principal name"))
        .await
        .expect("the service account is kept")
        .expect("the name is free");
    sqlx::query_scalar(
        "SELECT repository.name FROM permission_grant
         JOIN repository ON repository.id = permission_grant.repository
         WHERE principal_id = $1 AND action = 'read' ORDER BY 1",
    )
    .bind(arrival.principal.as_uuid())
    .fetch_all(&pool)
    .await
    .expect("the grants are readable")
}

#[tokio::test]
async fn whoever_joins_after_the_declaration_was_applied_holds_what_it_grants_them() {
    let database = OwnDatabase::migrated().await;
    said_applying(&database, "released;read=ci+lead,packages;read=lead");

    assert_eq!(reads_on_arrival(&database, "ci").await, ["released"]);
    assert_eq!(
        reads_on_arrival(&database, "lead").await,
        ["packages", "released"]
    );
}

#[tokio::test]
async fn whoever_joins_holds_nothing_on_a_repository_the_declaration_no_longer_names() {
    let database = OwnDatabase::migrated().await;
    said_applying(&database, "released;read=ci,packages;read=ci");
    said_applying(&database, "packages;read=ci");

    assert_eq!(reads_on_arrival(&database, "ci").await, ["packages"]);
}
