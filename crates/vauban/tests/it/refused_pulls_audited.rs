//! A pull policy refuses reaches the audit trail through `serve` as it runs: once for its reader,
//! as denied, naming its refusal.

use sqlx::PgPool;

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
