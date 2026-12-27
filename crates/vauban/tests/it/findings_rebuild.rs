//! `vauban maintain` answers a requested rebuild of the findings.

use sqlx::PgPool;
use uuid::Uuid;

use crate::own_database::OwnDatabase;
use crate::shown_on_failure::shown_on_failure;

#[tokio::test]
async fn maintain_rebuilds_the_findings_when_asked() {
    let database = OwnDatabase::migrated().await;
    let app = database.pool().await;
    let migration = PgPool::connect(&database.migration_url())
        .await
        .expect("the spec's own database");
    let artefact = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    sqlx::query(
        "INSERT INTO finding (artefact_digest, component_purl, path, feed, advisory_id)
         VALUES ($1, 'pkg:npm/gone@1.0.0', '/app/package.json', 'nowhere', 'GHSA-GONE')",
    )
    .bind(&artefact)
    .execute(&app)
    .await
    .expect("a finding nothing recorded would give");
    database
        .as_superuser("INSERT INTO vauban.findings_rebuild DEFAULT VALUES")
        .await;

    let maintained = database
        .vauban("maintain")
        .stdout(shown_on_failure())
        .stderr(shown_on_failure())
        .status();

    assert!(maintained.expect("vauban maintain runs").success());
    let answered: bool =
        sqlx::query_scalar("SELECT bool_and(rebuilt_at IS NOT NULL) FROM findings_rebuild")
            .fetch_one(&migration)
            .await
            .expect("the request is readable");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM finding WHERE artefact_digest = $1")
        .bind(&artefact)
        .fetch_one(&app)
        .await
        .expect("findings are readable");
    assert_eq!((answered, left), (true, 0));
}
