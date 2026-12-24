//! Groups of people declared once, in the access declaration, and granted on the repositories like
//! a name.

use std::path::PathBuf;
use std::process::Output;

use sqlx::PgPool;

use crate::own_database::OwnDatabase;

async fn people(pool: &PgPool, names: &[&str]) {
    for name in names {
        sqlx::query("INSERT INTO principal (id, name) VALUES (gen_random_uuid(), $1)")
            .bind(name)
            .execute(pool)
            .await
            .expect("a person is kept");
    }
}

/// A file holding `text`, in a directory of the spec's own.
fn access_file(text: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("groups-{}", uuid::Uuid::now_v7().simple()));
    std::fs::create_dir_all(&directory).expect("a directory of the spec's own");
    let file = directory.join("access.json");
    std::fs::write(&file, text).expect("the access file is written");
    file
}

fn applied(database: &OwnDatabase, repositories: &str, access: &str) -> Output {
    database
        .vauban("maintain")
        .arg("--apply-declaration")
        .env("VAUBAN_REPOSITORIES", repositories)
        .env("VAUBAN_ACCESS_FILE", access_file(access))
        .output()
        .expect("vauban maintain runs")
}

/// Who may do `action` on `repository`, by name, in order.
async fn holders(pool: &PgPool, action: &str, repository: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT p.name FROM permission_grant g
           JOIN principal p ON p.id = g.principal_id
           JOIN repository r ON r.id = g.repository
          WHERE r.name = $1 AND g.action = $2
          ORDER BY p.name",
    )
    .bind(repository)
    .bind(action)
    .fetch_all(pool)
    .await
    .expect("the grants are readable")
}

async fn repositories_kept(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM repository")
        .fetch_one(pool)
        .await
        .expect("the repositories are readable")
}

fn named(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[tokio::test]
async fn a_group_declared_once_grants_its_members_on_every_repository_that_names_it() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana", "ben"]).await;
    let access = r#"{"groups": {"backend": ["ana", "ben"]},
                     "repositories": {"web": {"read": ["@backend"]}, "api": {"write": ["@backend"]}}}"#;

    let output = applied(&database, "web,api", access);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        (
            holders(&pool, "read", "web").await,
            holders(&pool, "write", "api").await
        ),
        (named(&["ana", "ben"]), named(&["ana", "ben"]))
    );
}

#[tokio::test]
async fn a_member_taken_out_of_a_group_keeps_only_what_is_granted_otherwise() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana", "ben"]).await;
    let rights = r#""repositories": {"web": {"read": ["@backend"]}, "api": {"read": ["@backend", "ben"]},
                                      "docs": {"read": ["@writers"]}}"#;
    applied(
        &database,
        "web,api,docs",
        &format!(r#"{{"groups": {{"backend": ["ana", "ben"], "writers": ["ben"]}}, {rights}}}"#),
    );

    let output = applied(
        &database,
        "web,api,docs",
        &format!(r#"{{"groups": {{"backend": ["ana"], "writers": ["ben"]}}, {rights}}}"#),
    );

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        (
            holders(&pool, "read", "web").await,
            holders(&pool, "read", "api").await,
            holders(&pool, "read", "docs").await
        ),
        (named(&["ana"]), named(&["ana", "ben"]), named(&["ben"]))
    );
}

#[tokio::test]
async fn a_repository_naming_a_group_nobody_declared_is_refused_before_anything_is_applied() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let access =
        r#"{"groups": {"backend": ["ana"]}, "repositories": {"api": {"read": ["@frontend"]}}}"#;

    let output = applied(&database, "web,api", access);

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("@frontend"),
            repositories_kept(&pool).await
        ),
        (false, true, 0),
        "{said}"
    );
}

#[tokio::test]
async fn a_repository_s_own_line_naming_a_group_nobody_declared_is_refused_too() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;

    let output = applied(
        &database,
        "web;read=@frontend",
        r#"{"groups": {"backend": ["ana"]}}"#,
    );

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("@frontend"),
            repositories_kept(&pool).await
        ),
        (false, true, 0),
        "{said}"
    );
}

#[tokio::test]
async fn a_member_nobody_holds_the_name_of_is_skipped_and_said() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana"]).await;
    let access = r#"{"groups": {"backend": ["ana", "ghost"]}, "repositories": {"web": {"read": ["@backend"]}}}"#;

    let output = applied(&database, "web", access);

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("`ghost`"),
            holders(&pool, "read", "web").await
        ),
        (true, true, named(&["ana"])),
        "{said}"
    );
}

#[tokio::test]
async fn a_group_that_names_no_member_is_refused_by_its_name() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;

    let output = applied(&database, "web", r#"{"groups": {"backend": []}}"#);

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("`backend`"),
            repositories_kept(&pool).await
        ),
        (false, true, 0),
        "{said}"
    );
}

#[tokio::test]
async fn a_group_that_names_another_group_is_refused() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;

    let output = applied(
        &database,
        "web",
        r#"{"groups": {"backend": ["ana", "@ops"], "ops": ["ben"]}}"#,
    );

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("@ops"),
            repositories_kept(&pool).await
        ),
        (false, true, 0),
        "{said}"
    );
}
