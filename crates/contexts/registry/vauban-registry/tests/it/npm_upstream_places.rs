//! However many packages are asked for at once, a remote npm repository reads from its upstream as
//! many of their documents as it has places for.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use futures_util::future::try_join_all;
use serde_json::json;
use vauban_registry::application::port::{PackumentPart, Repositories};
use vauban_registry::application::{DownloadPlaces, PackagePullThrough};
use vauban_registry::infrastructure::npm_upstream::HttpPackageUpstream;
use vauban_registry::infrastructure::postgres::{PostgresRepositories, PostgresUpstreamPackuments};

use crate::oci::Registry;

const PLACES: usize = 3;

/// An upstream that lists any package, slowly, and the most requests it answered at once.
async fn a_slow_upstream() -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let origin = format!("http://{}", listener.local_addr().expect("a bound address"));
    let (answering, most) = (Arc::<AtomicUsize>::default(), Arc::<AtomicUsize>::default());
    let counted = most.clone();
    let router = Router::new().fallback(async move || {
        counted.fetch_max(
            answering.fetch_add(1, Ordering::SeqCst) + 1,
            Ordering::SeqCst,
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        answering.fetch_sub(1, Ordering::SeqCst);
        axum::Json(json!({ "versions": {} }))
    });
    tokio::spawn(async move { axum::serve(listener, router).await });
    (origin, most)
}

#[tokio::test]
async fn reads_as_many_documents_at_once_as_there_are_places_for_them() {
    let (origin, most) = a_slow_upstream().await;
    let name = format!("npmjs/{}", uuid::Uuid::now_v7().simple());
    let registry = Registry::declaring_all(&[format!("{name}={origin};ecosystem=npm")]).await;
    let repositories = PostgresRepositories::new(registry.pool());
    let repository = repositories
        .find(&name.parse().expect("a repository name"))
        .await
        .expect("the repositories answer")
        .expect("a declared repository");
    let pull_through = PackagePullThrough {
        upstream: HttpPackageUpstream::new(),
        packuments: PostgresUpstreamPackuments::new(registry.pool()),
        refresh_after: Duration::from_secs(600),
        places: DownloadPlaces::new(8),
        document_places: DownloadPlaces::new(PLACES),
    };
    let packages: Vec<String> = (0..12).map(|n| format!("package-{n}")).collect();

    try_join_all(packages.iter().map(|package| {
        pull_through.packument(&repositories, &repository, package, PackumentPart::Whole)
    }))
    .await
    .expect("the packages are read");

    assert_eq!(most.load(Ordering::SeqCst), PLACES);
}
