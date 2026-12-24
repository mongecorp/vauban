//! A pull policy refuses reaches the audit trail through `serve` as it runs: once for its reader,
//! as denied, naming its refusal.

use sqlx::PgPool;

use crate::own_database::OwnDatabase;
use crate::score_refusals::{
    IMAGE, LEFT_PAD, REPOSITORY, judged, pushed_holding_left_pad, scored_from_nine,
};

/// The refusal a refused answer names, `dn_…`.
fn refusal_named(body: &str) -> String {
    let start = body.find("dn_").expect("a refusal names its denial");
    body[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

#[tokio::test]
async fn an_image_refused_twice_to_its_reader_is_recorded_once_as_denied_naming_its_refusal() {
    let registry = scored_from_nine("oci", "npm", LEFT_PAD).await;
    pushed_holding_left_pad(&registry, "scored");
    let path = format!("/v2/{REPOSITORY}/manifests/scored");

    let refused = judged(&registry, &path, IMAGE);
    judged(&registry, &path, IMAGE);

    let audit = PgPool::connect(&registry.database.audit_url())
        .await
        .expect("the audit writer connects");
    let recorded: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT code, outcome, decision_reference FROM audit_record WHERE code = 'pull_refused'",
    )
    .fetch_all(&audit)
    .await
    .expect("the audit writer reads the record");
    assert_eq!(
        recorded,
        [(
            "pull_refused".to_owned(),
            "denied".to_owned(),
            Some(refusal_named(&refused.body))
        )]
    );
}

/// Keeps a meeting of `refusal` by a reader of its own, `months` whole months before this month.
async fn met_months_ago(pool: &PgPool, refusal: &str, months: i32) {
    sqlx::query(
        "INSERT INTO pull_refusal_met (reader, refusal, met_at)
         VALUES ($1, $2, date_trunc('month', now()) - make_interval(months => $3) - interval '1 day')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(refusal)
    .bind(months)
    .execute(pool)
    .await
    .expect("the meeting is kept");
}

#[tokio::test]
async fn maintain_forgets_the_refusals_met_before_the_audit_record_it_keeps() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    met_months_ago(&pool, "dn_past", 3).await;
    met_months_ago(&pool, "dn_kept", 2).await;

    let maintained = database
        .vauban("maintain")
        .env("VAUBAN_AUDIT_RETENTION_MONTHS", "3")
        .output()
        .expect("vauban maintain runs");

    let remembered: Vec<String> =
        sqlx::query_scalar("SELECT refusal FROM pull_refusal_met ORDER BY refusal")
            .fetch_all(&pool)
            .await
            .expect("the meetings are readable");
    assert_eq!(
        (maintained.status.success(), remembered),
        (true, vec!["dn_kept".to_owned()])
    );
}
