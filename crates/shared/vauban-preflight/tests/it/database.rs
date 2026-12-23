//! What `vauban migrate` refuses to start without, read from the database.

use sqlx::{Connection, PgConnection};
use vauban_preflight::{REQUIRED_ROLES, database_gaps, rebuild_sizes};

const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn connected(url: &str) -> PgConnection {
    PgConnection::connect(url)
        .await
        .expect("the database `just up` starts")
}

fn prerequisites(gaps: &[vauban_preflight::Gap]) -> Vec<&str> {
    gaps.iter().map(|gap| gap.prerequisite.as_str()).collect()
}

#[tokio::test]
async fn finds_no_gap_in_the_database_just_up_prepares() {
    let mut migration = connected(MIGRATION).await;

    let gaps = database_gaps(&mut migration, REQUIRED_ROLES, None)
        .await
        .unwrap();

    assert_eq!(prerequisites(&gaps), Vec::<&str>::new());
}

#[tokio::test]
async fn names_a_role_the_migrations_grant_to_that_does_not_exist() {
    let mut migration = connected(MIGRATION).await;

    let gaps = database_gaps(&mut migration, &["vauban_app", "vauban_absent"], None)
        .await
        .unwrap();

    assert_eq!(prerequisites(&gaps), ["the role vauban_absent"]);
    assert!(
        gaps[0].remedy.contains("CREATE ROLE vauban_absent"),
        "{}",
        gaps[0].remedy
    );
}

#[tokio::test]
async fn names_a_search_path_that_names_no_schema() {
    let mut migration = connected(MIGRATION).await;
    sqlx::query("SET search_path = ''")
        .execute(&mut migration)
        .await
        .unwrap();

    let gaps = database_gaps(&mut migration, REQUIRED_ROLES, None)
        .await
        .unwrap();

    assert_eq!(
        prerequisites(&gaps),
        ["a schema on the migration role's search_path"]
    );
}

#[tokio::test]
async fn names_a_role_that_may_not_create_in_the_schema() {
    let mut app = connected(APP).await;

    let gaps = database_gaps(&mut app, REQUIRED_ROLES, None).await.unwrap();

    assert_eq!(prerequisites(&gaps), ["the right to create in the schema"]);
}

#[tokio::test]
async fn reports_every_gap_in_one_run_not_the_first() {
    let mut migration = connected(MIGRATION).await;
    sqlx::query("SET search_path = ''")
        .execute(&mut migration)
        .await
        .unwrap();

    let gaps = database_gaps(&mut migration, &["vauban_absent"], None)
        .await
        .unwrap();

    assert_eq!(
        prerequisites(&gaps),
        [
            "a schema on the migration role's search_path",
            "the role vauban_absent"
        ]
    );
}

#[tokio::test]
async fn names_declared_storage_too_small_for_a_rebuild() {
    let mut migration = connected(MIGRATION).await;

    let gaps = database_gaps(&mut migration, REQUIRED_ROLES, Some(1))
        .await
        .unwrap();

    assert_eq!(prerequisites(&gaps), ["room for a rebuild of the findings"]);
}

#[tokio::test]
async fn finds_room_in_declared_storage_large_enough() {
    let mut migration = connected(MIGRATION).await;

    let gaps = database_gaps(&mut migration, REQUIRED_ROLES, Some(u64::MAX))
        .await
        .unwrap();

    assert_eq!(prerequisites(&gaps), Vec::<&str>::new());
}

#[tokio::test]
async fn counts_the_findings_of_a_schema_older_than_their_summary() {
    let mut migration = connected(MIGRATION).await;
    sqlx::raw_sql(
        "CREATE TEMP TABLE finding AS SELECT generate_series(1, 10000) AS id;
         SET search_path = pg_temp",
    )
    .execute(&mut migration)
    .await
    .unwrap();
    let findings: i64 = sqlx::query_scalar("SELECT pg_total_relation_size('finding')")
        .fetch_one(&mut migration)
        .await
        .unwrap();

    let sizes = rebuild_sizes(&mut migration).await.unwrap();

    assert_eq!(sizes.tables, 2 * findings.unsigned_abs());
}

#[tokio::test]
async fn measures_the_finding_table_the_migrations_create() {
    let mut migration = connected(MIGRATION).await;

    let exists: bool = sqlx::query_scalar("SELECT to_regclass('finding') IS NOT NULL")
        .fetch_one(&mut migration)
        .await
        .unwrap();

    assert!(exists, "the headroom check measures a table named finding");
}
