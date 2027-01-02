//! The worker reads a remote's npm package document again once a stale read asked it to, as the
//! outbox delivers that ask.

use crate::npm_remote::{Serving, aged, an_upstream, mirroring};
use crate::oci::Registry;

use serde_json::json;
use vauban_outbox::Handler;
use vauban_registry::application::{DownloadPlaces, PackagePullThrough};
use vauban_registry::infrastructure::npm_upstream::HttpPackageUpstream;
use vauban_registry::infrastructure::postgres::{
    PostgresPackageVersions, PostgresRepositories, PostgresUpstreamPackuments,
};
use vauban_registry::infrastructure::upstream_packument_events::UpstreamPackumentStaleHandler;

fn handler(
    registry: &Registry,
) -> UpstreamPackumentStaleHandler<
    PostgresRepositories,
    PostgresPackageVersions,
    HttpPackageUpstream,
    PostgresUpstreamPackuments,
> {
    UpstreamPackumentStaleHandler::new(
        PostgresRepositories::new(registry.pool()),
        PostgresPackageVersions::new(registry.pool()),
        PackagePullThrough {
            upstream: HttpPackageUpstream::new(),
            packuments: PostgresUpstreamPackuments::new(registry.pool()),
            refresh_after: std::time::Duration::from_secs(600),
            places: DownloadPlaces::new(8),
            document_places: DownloadPlaces::new(3),
        },
    )
}

#[tokio::test]
async fn reads_the_document_again_once_its_staleness_is_delivered() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.read_versions(None, "left-pad").await;
    aged(&registry).await;
    upstream.serve(Serving::Published);

    handler(&registry)
        .handle(&json!({ "repository": registry.name, "package": "left-pad" }))
        .await
        .expect("the delivery is handled");

    let listed = registry.read_versions(None, "left-pad").await;
    assert!(listed.iter().any(|version| version.version == "1.2.0"));
}

#[tokio::test]
async fn fails_a_delivery_that_names_no_package() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    let handled = handler(&registry)
        .handle(&json!({ "repository": registry.name }))
        .await;

    assert!(handled.is_err());
}
