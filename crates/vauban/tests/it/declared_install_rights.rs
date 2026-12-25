//! Who administers the install and who sets its policy, declared in the access file beside who may
//! do what on the repositories.

use std::path::PathBuf;
use std::process::Output;

use sqlx::PgPool;
use vauban_identity::application::{Principals, appoint_install_administrator};
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};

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

async fn service_account(pool: &PgPool, name: &str) {
    PostgresPrincipals::new(pool.clone())
        .create_service(&name.parse().expect("a principal name"))
        .await
        .expect("the service account is kept");
}

async fn appointed(pool: &PgPool, name: &str) {
    appoint_install_administrator(
        &PostgresPrincipals::new(pool.clone()),
        &PostgresGrants::new(pool.clone()),
        &name.parse().expect("a principal name"),
    )
    .await
    .expect("the install's administrator is appointed");
}

/// A file holding `text`, in a directory of the spec's own.
fn access_file(text: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("access-{}", uuid::Uuid::now_v7().simple()));
    std::fs::create_dir_all(&directory).expect("a directory of the spec's own");
    let file = directory.join("access.json");
    std::fs::write(&file, text).expect("the access file is written");
    file
}

fn applied(database: &OwnDatabase, access: &PathBuf) -> Output {
    database
        .vauban("maintain")
        .arg("--apply-declaration")
        .env("VAUBAN_REPOSITORIES", "web")
        .env("VAUBAN_ACCESS_FILE", access)
        .output()
        .expect("vauban maintain runs")
}

/// Who may do `action` on the install, by name, in order.
async fn holders(pool: &PgPool, action: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT p.name FROM permission_grant g
           JOIN principal p ON p.id = g.principal_id
          WHERE g.repository IS NULL AND g.action = $1
          ORDER BY p.name",
    )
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

/// Each audited change to the install's rights: its code, the right, and to whom, in order.
async fn audited(database: &OwnDatabase) -> Vec<(String, String, String)> {
    let audit = PgPool::connect(&database.audit_url())
        .await
        .expect("the audit writer connects");
    let changes: Vec<(String, String, uuid::Uuid)> = sqlx::query_as(
        "SELECT code, action, principal FROM audit_record
          WHERE code LIKE 'install_right_%' ORDER BY id",
    )
    .fetch_all(&audit)
    .await
    .expect("the audit writer reads the record");
    let pool = database.pool().await;
    let mut named = Vec::with_capacity(changes.len());
    for (code, action, principal) in changes {
        let name: String = sqlx::query_scalar("SELECT name FROM principal WHERE id = $1")
            .bind(principal)
            .fetch_one(&pool)
            .await
            .expect("the principal is readable");
        named.push((code, action, name));
    }
    named
}

/// The outcome of each decision a change to the install's rights is audited under, in order.
async fn outcomes(database: &OwnDatabase) -> Vec<String> {
    let audit = PgPool::connect(&database.audit_url())
        .await
        .expect("the audit writer connects");
    sqlx::query_scalar(
        "SELECT outcome FROM audit_record WHERE code LIKE 'install_right_%' ORDER BY id",
    )
    .fetch_all(&audit)
    .await
    .expect("the audit writer reads the record")
}

#[tokio::test]
async fn each_install_right_given_or_taken_back_is_recorded_as_permitted() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana", "ben"]).await;
    applied(
        &database,
        &access_file(r#"{"install": {"administer": ["ana"], "set-policy": ["ben"]}}"#),
    );

    applied(
        &database,
        &access_file(r#"{"install": {"administer": ["ana"]}}"#),
    );

    assert_eq!(
        outcomes(&database).await,
        ["permitted", "permitted", "permitted"]
    );
}

#[tokio::test]
async fn the_access_file_names_who_administers_the_install_and_who_sets_its_policy() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana", "ben", "cy"]).await;
    let access = access_file(
        r#"{"groups": {"security": ["cy"]},
            "install": {"administer": ["ana", "ben"], "set-policy": ["@security"]}}"#,
    );

    let output = applied(&database, &access);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        (
            holders(&pool, "administer").await,
            holders(&pool, "set_policy").await
        ),
        (
            vec!["ana".to_owned(), "ben".to_owned()],
            vec!["cy".to_owned()]
        )
    );
}

#[tokio::test]
async fn a_service_account_named_on_the_install_refuses_the_file_by_name_and_nothing_is_applied() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana"]).await;
    service_account(&pool, "ci").await;
    let access = access_file(r#"{"install": {"administer": ["ana", "ci"]}}"#);

    let output = applied(&database, &access);

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("`ci`"),
            repositories_kept(&pool).await,
            holders(&pool, "administer").await
        ),
        (false, true, 0, Vec::<String>::new()),
        "{said}"
    );
}

#[tokio::test]
async fn a_service_account_named_through_a_group_refuses_the_file_by_name() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana"]).await;
    service_account(&pool, "ci").await;
    let access = access_file(
        r#"{"groups": {"security": ["ana", "ci"]}, "install": {"set-policy": ["@security"]}}"#,
    );

    let output = applied(&database, &access);

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("`ci`"),
            holders(&pool, "set_policy").await
        ),
        (false, true, Vec::<String>::new()),
        "{said}"
    );
}

#[tokio::test]
async fn an_install_right_the_file_no_longer_gives_is_taken_back() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana", "ben"]).await;
    applied(
        &database,
        &access_file(r#"{"install": {"administer": ["ana", "ben"]}}"#),
    );

    let output = applied(
        &database,
        &access_file(r#"{"install": {"administer": ["ana"]}}"#),
    );

    assert!(output.status.success(), "{output:?}");
    assert_eq!(holders(&pool, "administer").await, ["ana"]);
}

#[tokio::test]
async fn the_operator_keeps_the_install_when_the_file_names_them_and_then_no_longer_does() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["operator"]).await;
    appointed(&pool, "operator").await;
    applied(
        &database,
        &access_file(r#"{"install": {"administer": ["operator"], "set-policy": ["operator"]}}"#),
    );

    let output = applied(&database, &access_file(r#"{"install": {}}"#));

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        (
            holders(&pool, "administer").await,
            holders(&pool, "set_policy").await
        ),
        (vec!["operator".to_owned()], vec!["operator".to_owned()])
    );
}

#[tokio::test]
async fn an_administrator_appointed_after_the_file_named_them_keeps_the_install_once_it_does_not() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana"]).await;
    applied(
        &database,
        &access_file(r#"{"install": {"administer": ["ana"], "set-policy": ["ana"]}}"#),
    );
    appointed(&pool, "ana").await;

    let output = applied(&database, &access_file(r#"{"install": {}}"#));

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        (
            holders(&pool, "administer").await,
            holders(&pool, "set_policy").await
        ),
        (vec!["ana".to_owned()], vec!["ana".to_owned()])
    );
}

#[tokio::test]
async fn an_install_right_given_to_a_name_nobody_holds_is_said_and_never_given_later() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let access = access_file(r#"{"install": {"administer": ["ana"]}}"#);

    let output = applied(&database, &access);
    people(&pool, &["ana"]).await;

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("`ana`"),
            holders(&pool, "administer").await
        ),
        (true, true, Vec::<String>::new()),
        "{said}"
    );
}

#[tokio::test]
async fn each_install_right_given_or_taken_back_is_audited_by_name() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana", "ben"]).await;
    applied(
        &database,
        &access_file(r#"{"install": {"administer": ["ana"], "set-policy": ["ben"]}}"#),
    );

    applied(
        &database,
        &access_file(r#"{"install": {"administer": ["ana"]}}"#),
    );

    assert_eq!(
        audited(&database).await,
        [
            (
                "install_right_given".to_owned(),
                "administer".to_owned(),
                "ana".to_owned()
            ),
            (
                "install_right_given".to_owned(),
                "set_policy".to_owned(),
                "ben".to_owned()
            ),
            (
                "install_right_taken_back".to_owned(),
                "set_policy".to_owned(),
                "ben".to_owned()
            ),
        ]
    );
}

async fn in_state(pool: &PgPool, name: &str, state: &str) {
    sqlx::query("UPDATE principal SET state = $2 WHERE name = $1")
        .bind(name)
        .bind(state)
        .execute(pool)
        .await
        .expect("the principal's state is kept");
}

#[tokio::test]
async fn a_name_whose_account_is_not_active_yet_is_given_no_right_on_the_install_now_or_once_it_is()
{
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana"]).await;
    in_state(&pool, "ana", "pre_activated").await;
    let output = applied(
        &database,
        &access_file(r#"{"install": {"administer": ["ana"]}}"#),
    );
    let held_before = holders(&pool, "administer").await;

    in_state(&pool, "ana", "active").await;

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("`ana`"),
            held_before,
            holders(&pool, "administer").await
        ),
        (true, true, Vec::<String>::new(), Vec::<String>::new()),
        "{said}"
    );
}

#[tokio::test]
async fn an_ended_account_loses_the_install_right_the_file_gave_it() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana", "ben"]).await;
    let access = access_file(r#"{"install": {"administer": ["ana", "ben"]}}"#);
    applied(&database, &access);
    in_state(&pool, "ben", "ended").await;

    let output = applied(&database, &access);

    assert!(output.status.success(), "{output:?}");
    assert_eq!(holders(&pool, "administer").await, ["ana"]);
}

#[tokio::test]
async fn a_service_account_the_same_file_declares_refuses_it_by_name_and_nothing_is_applied() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let access =
        access_file(r#"{"service-accounts": {"ci": {}}, "install": {"administer": ["ci"]}}"#);

    let output = applied(&database, &access);

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            said.contains("`ci`"),
            repositories_kept(&pool).await,
            holders(&pool, "administer").await
        ),
        (false, true, 0, Vec::<String>::new()),
        "{said}"
    );
}

#[tokio::test]
async fn each_right_given_or_taken_back_on_the_install_is_said_by_name() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    people(&pool, &["ana", "ben"]).await;
    let first = applied(
        &database,
        &access_file(r#"{"install": {"administer": ["ana"], "set-policy": ["ben"]}}"#),
    );

    let second = applied(
        &database,
        &access_file(r#"{"install": {"administer": ["ana"]}}"#),
    );

    let (first, second) = (
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&second.stdout),
    );
    assert_eq!(
        (
            first.contains("gave `ana` the right to administer the install"),
            first.contains("gave `ben` the right to set the install's policy"),
            second.contains("took back from `ben` the right to set the install's policy"),
            second.contains("`ana`"),
        ),
        (true, true, true, false),
        "{first}{second}"
    );
}

#[tokio::test]
async fn a_name_skipped_on_the_install_is_said_with_its_group_and_what_to_do() {
    let database = OwnDatabase::migrated().await;
    let access = access_file(
        r#"{"groups": {"security": ["sam"]}, "install": {"set-policy": ["@security"]}}"#,
    );

    let output = applied(&database, &access);

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            said.contains("`sam` through `@security`"),
            said.contains("apply the declaration again once their account is active")
        ),
        (true, true),
        "{said}"
    );
}

#[tokio::test]
async fn a_declaration_naming_no_repository_says_the_access_file_is_not_applied_either() {
    let database = OwnDatabase::migrated().await;
    let access = access_file(r#"{"install": {"administer": ["ana"]}}"#);

    let output = database
        .vauban("maintain")
        .arg("--apply-declaration")
        .env("VAUBAN_ACCESS_FILE", &access)
        .output()
        .expect("vauban maintain runs");

    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.contains("nothing applied, the access declaration included"),
        "{said}"
    );
}
