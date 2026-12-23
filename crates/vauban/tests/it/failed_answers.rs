//! `serve` without its database counts what it fails to answer, by protocol, though `/health` answers.

use crate::served_registry::ServedRegistry;

const JSON: &str = "application/json";

#[tokio::test]
async fn every_protocol_counts_what_it_fails_once_serve_loses_its_database() {
    let registry = ServedRegistry::holding(&["team/app"]).await;
    let asked = |path: &str| registry.asks("GET", path, JSON, b"");
    registry.database.closes_to_vauban().await;

    let failed = [
        "/v2/team/app/manifests/v1",
        "/npm/team/app/left-pad",
        "/maven/team/app/a/b/1/b-1.jar",
        "/api/session",
    ]
    .map(|path| asked(path).status);

    let counted = asked("/metrics").body;
    assert_eq!(
        (failed, asked("/health").status),
        ([500, 503, 503, 503], 200)
    );
    for series in [
        r#"protocol="oci",status="500""#,
        r#"protocol="npm",status="503""#,
        r#"protocol="maven",status="503""#,
        r#"protocol="api",status="503""#,
    ] {
        let series = format!("vauban_requests_failed_total{{{series}}} 1\n");
        assert!(counted.contains(&series), "{series}{counted}");
    }
}
