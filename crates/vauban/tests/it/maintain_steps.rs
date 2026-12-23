//! A step of `vauban maintain` that fails keeps none of the others from running.

use sqlx::PgPool;

use crate::own_database::OwnDatabase;

/// A rebuild asked for that cannot start: a view stands where it writes its table.
const A_REBUILD_THAT_FAILS: &str = "
    INSERT INTO vauban.findings_rebuild DEFAULT VALUES;
    CREATE VIEW vauban.finding_next AS SELECT 1 AS taken;
";

#[tokio::test]
async fn blobs_are_collected_though_the_findings_rebuild_fails_and_the_run_names_it() {
    let database = OwnDatabase::migrated().await;
    database.as_superuser(A_REBUILD_THAT_FAILS).await;

    let maintained = database.vauban("maintain").output();

    let maintained = maintained.expect("vauban maintain runs");
    let (said, failed) = (
        String::from_utf8_lossy(&maintained.stdout),
        String::from_utf8_lossy(&maintained.stderr),
    );
    assert!(!maintained.status.success());
    assert!(said.contains("vauban maintain: collected"), "{said}");
    let last = failed.lines().last().unwrap_or_default();
    assert!(
        last.contains("these steps failed: the findings rebuild"),
        "{failed}"
    );
}

#[tokio::test]
async fn a_rebuild_without_the_room_declared_for_it_waits_and_the_run_says_what_it_needs() {
    let database = OwnDatabase::migrated().await;
    let request = "INSERT INTO vauban.findings_rebuild DEFAULT VALUES;
                   CREATE TABLE vauban.finding_next (left_behind int);";
    database.as_superuser(request).await;
    database
        .as_superuser("ALTER TABLE vauban.finding_next OWNER TO vauban_migration")
        .await;

    let maintained = database
        .vauban("maintain")
        .env("VAUBAN_DATABASE_STORAGE_BYTES", "1000")
        .output();

    let maintained = maintained.expect("vauban maintain runs");
    let failed = String::from_utf8_lossy(&maintained.stderr);
    let last = failed.lines().last().unwrap_or_default();
    assert!(
        last.contains("of the 1000 bytes declared in VAUBAN_DATABASE_STORAGE_BYTES"),
        "{last}"
    );
    let (is_waiting, is_unfinished): (bool, bool) = sqlx::query_as(
        "SELECT (SELECT bool_and(rebuilt_at IS NULL) FROM findings_rebuild),
                to_regclass('finding_next') IS NOT NULL",
    )
    .fetch_one(
        &PgPool::connect(&database.migration_url())
            .await
            .expect("the spec's own database"),
    )
    .await
    .expect("the request is readable");
    assert_eq!((is_waiting, is_unfinished), (true, false));
}
