//! A pull refused because `serve` cannot read the verdicts is counted by the hour, for the overview.

use crate::served_registry::ServedRegistry;

const REPOSITORY: &str = "team/enforcing";
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const JSON: &str = "application/json";

#[tokio::test]
async fn every_pull_refused_while_the_verdicts_cannot_be_read_is_counted() {
    let mut registry = ServedRegistry::holding(&[REPOSITORY]).await;
    let (config, layer) = (
        registry.uploads(REPOSITORY, b"{}"),
        registry.uploads(REPOSITORY, b"layer"),
    );
    let image = registry.pushes(
        REPOSITORY,
        MANIFEST,
        &format!(
            r#"{{"schemaVersion":2,"mediaType":"{MANIFEST}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config}","size":2}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{layer}","size":5}}]}}"#
        ),
    );
    let database = &registry.database;
    database
        .as_superuser(
            "UPDATE vauban.repository SET is_enforcement_enabled = true;
             REVOKE SELECT ON vauban.verdict FROM vauban_app;",
        )
        .await;

    let path = format!("/v2/{REPOSITORY}/manifests/{image}");
    let refused = [(); 2].map(|()| registry.asks("GET", &path, JSON, b"").status);
    registry.stops_serving();

    let counted: Option<i64> =
        sqlx::query_scalar("SELECT sum(pulls)::bigint FROM unavailable_pull")
            .fetch_one(&registry.database.pool().await)
            .await
            .expect("the hours are readable");
    assert_eq!((refused, counted), ([503, 503], Some(2)));
}
