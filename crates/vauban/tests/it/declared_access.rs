//! Who may do what on the repositories, declared in a file of its own beside the repositories and
//! linked to them by name.

use std::path::PathBuf;
use std::process::Output;

use sqlx::PgPool;
use vauban_identity::application::Principals;
use vauban_identity::infrastructure::postgres::PostgresPrincipals;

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
    let directory = std::env::temp_dir().join(format!("access-{}", uuid::Uuid::now_v7().simple()));
    std::fs::create_dir_all(&directory).expect("a directory of the spec's own");
    let file = directory.join("access.json");
    std::fs::write(&file, text).expect("the access file is written");
    file
}

fn applied(database: &OwnDatabase, repositories: &str, access: Option<&PathBuf>) -> Output {
    let mut maintain = database.vauban("maintain");
    maintain
        .arg("--apply-declaration")
        .env("VAUBAN_REPOSITORIES", repositories);
    if let Some(access) = access {
        maintain.env("VAUBAN_ACCESS_FILE", access);
    }
    maintain.output().expect("vauban maintain runs")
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

#[tokio::test]
async fn the_access_file_grants_named_principals_on_a_declared_repository() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana", "ci"]).await;
    let access = access_file(
        r#"{"repositories": {"web": {"read": ["ana", "ci"], "write": ["ci"], "set-policy": ["ana"]}}}"#,
    );

    let output = applied(&database, "web;enforce", Some(&access));

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        (
            holders(&pool, "read", "web").await,
            holders(&pool, "write", "web").await,
            holders(&pool, "set_policy", "web").await
        ),
        (
            vec!["ana".to_owned(), "ci".to_owned()],
            vec!["ci".to_owned()],
            vec!["ana".to_owned()]
        )
    );
}

#[tokio::test]
async fn access_to_a_repository_nobody_declared_is_refused_by_name_and_nothing_is_applied() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let access = access_file(r#"{"repositories": {"api": {"read": ["ana"]}}}"#);

    let output = applied(&database, "web", Some(&access));

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("`api`"),
            repositories_kept(&pool).await
        ),
        (false, true, 0),
        "{said}"
    );
}

#[tokio::test]
async fn a_repository_given_rights_on_its_line_and_in_the_access_file_is_refused_by_name() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let access = access_file(r#"{"repositories": {"web": {"read": ["ana"]}}}"#);

    let output = applied(&database, "web;read=ben,api", Some(&access));

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("`web`"),
            repositories_kept(&pool).await
        ),
        (false, true, 0),
        "{said}"
    );
}

#[tokio::test]
async fn an_access_file_naming_a_right_it_does_not_offer_is_refused_by_that_name() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let access = access_file(r#"{"repositories": {"web": {"administer": ["ana"]}}}"#);

    let output = applied(&database, "web", Some(&access));

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("administer"),
            repositories_kept(&pool).await
        ),
        (false, true, 0),
        "{said}"
    );
}

#[tokio::test]
async fn an_access_file_that_cannot_be_read_applies_nothing() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let missing = std::env::temp_dir()
        .join("no-such-directory")
        .join("access.json");

    let output = applied(&database, "web;read=ana", Some(&missing));

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("access.json"),
            repositories_kept(&pool).await
        ),
        (false, true, 0),
        "{said}"
    );
}

#[tokio::test]
async fn rights_on_a_repository_s_own_line_keep_working_without_an_access_file() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana"]).await;

    let output = applied(&database, "web;read=ana", None);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(holders(&pool, "read", "web").await, ["ana"]);
}

#[tokio::test]
async fn rights_moved_from_a_repository_s_line_into_the_access_file_are_held_as_before() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana", "ci"]).await;
    applied(&database, "web;read=ana+ci;write=ci", None);
    let before = (
        holders(&pool, "read", "web").await,
        holders(&pool, "write", "web").await,
    );
    let access =
        access_file(r#"{"repositories": {"web": {"read": ["ana", "ci"], "write": ["ci"]}}}"#);

    let output = applied(&database, "web", Some(&access));

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        (
            holders(&pool, "read", "web").await,
            holders(&pool, "write", "web").await
        ),
        before
    );
}

#[tokio::test]
async fn whoever_joins_after_the_access_file_was_applied_holds_what_it_gives_them() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let access = access_file(r#"{"repositories": {"web": {"read": ["ci"], "write": ["ci"]}}}"#);
    let output = applied(&database, "web", Some(&access));
    assert!(output.status.success(), "{output:?}");

    let joined = PostgresPrincipals::new(pool.clone())
        .create_service(&"ci".parse().expect("a principal name"))
        .await;

    assert!(joined.expect("the service account is kept").is_some());
    assert_eq!(
        (
            holders(&pool, "read", "web").await,
            holders(&pool, "write", "web").await
        ),
        (vec!["ci".to_owned()], vec!["ci".to_owned()])
    );
}
