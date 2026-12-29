//! `/metrics` names a repository only to a scrape whose token may read it.

use crate::served_registry::ServedRegistry;

const JSON: &str = "application/json";

/// An install scraped by its holder, then asked for a blob pushed to `team/app`; its holder may not
/// read `team/secret`.
async fn used() -> ServedRegistry {
    let registry = ServedRegistry::holding(&["team/app"]).await;
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
         VALUES (gen_random_uuid(), 'team/secret', 'local', 'oci', false)",
    )
    .execute(&registry.database.pool().await)
    .await
    .expect("a repository is insertable");
    registry.asks("GET", "/metrics", JSON, b"");
    let digest = registry.uploads("team/app", b"a layer");
    let pulled = registry.asks("GET", &format!("/v2/team/app/blobs/{digest}"), JSON, b"");
    assert_eq!((pulled.status, pulled.body.as_str()), (200, "a layer"));
    registry
}

#[tokio::test]
async fn a_scrape_with_a_token_reads_what_each_repository_it_may_read_was_asked() {
    let metrics = used().await.asks("GET", "/metrics", JSON, b"").body;

    for series in [
        r#"requests_total{protocol="oci",repository="team/app",operation="read",outcome="served"} 1"#,
        r#"requests_total{protocol="oci",repository="team/app",operation="write",outcome="served"} 1"#,
        r#"sent_bytes_total{protocol="oci",repository="team/app"} 7"#,
    ] {
        let series = format!("\nvauban_repository_{series}\n");
        assert!(metrics.contains(&series), "{series}{metrics}");
    }
    assert!(!metrics.contains("team/secret"), "{metrics}");
}

#[tokio::test]
async fn a_scrape_without_a_token_reads_the_rest_and_no_repository_s_name() {
    let metrics = used().await.reads_anonymously("/metrics").body;

    let answered = "vauban_request_duration_seconds_count{protocol=\"oci\",operation=\"read\"} 1\n";
    assert!(metrics.contains(answered), "{metrics}");
    assert!(!metrics.contains("repository="), "{metrics}");
}
