//! A remote npm repository serves what it holds while its upstream fails: the documents it
//! kept, their dist-tags and the tarballs it holds, and nothing it never fetched.

use crate::npm_remote::{Serving, Unenforced, aged, an_upstream, mirroring};
use crate::oci::Registry;

use vauban_registry::application::port::Repositories;
use vauban_registry::application::{Downloaded, PackageReadingUnavailable};
use vauban_registry::domain::UpstreamStanding;
use vauban_registry::infrastructure::postgres::PostgresRepositories;

async fn listed(registry: &Registry) -> Vec<String> {
    registry
        .read_versions(None, "left-pad")
        .await
        .into_iter()
        .map(|version| version.version)
        .collect()
}

async fn standing(registry: &Registry) -> UpstreamStanding {
    let repositories = PostgresRepositories::new(registry.pool());
    let repository = repositories
        .find(&registry.repository())
        .await
        .expect("the repositories answer")
        .expect("a declared repository");
    repositories
        .upstream_standing(repository.authority())
        .await
        .expect("the standing is readable")
}

#[tokio::test]
async fn lists_the_document_it_kept_while_its_upstream_fails() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.read_versions(None, "left-pad").await;
    upstream.serve(Serving::Failing);

    assert_eq!(listed(&registry).await, ["1.0.0", "1.1.0"]);
}

#[tokio::test]
async fn lists_a_stale_document_it_kept_while_its_upstream_fails() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.read_versions(None, "left-pad").await;
    aged(&registry).await;
    upstream.serve(Serving::Failing);

    assert_eq!(listed(&registry).await, ["1.0.0", "1.1.0"]);
}

#[tokio::test]
async fn names_the_dist_tags_it_kept_while_its_upstream_fails() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.read_versions(None, "left-pad").await;
    upstream.serve(Serving::Failing);

    let tags = registry.read_tags(None, "left-pad").await;

    assert_eq!(tags.get("latest"), Some(&"1.1.0".to_owned()));
}

#[tokio::test]
async fn serves_a_tarball_it_holds_while_its_upstream_fails() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;
    upstream.serve(Serving::Failing);

    let downloaded = registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert!(matches!(downloaded, Downloaded::Served(_)));
}

#[tokio::test]
async fn answers_its_upstream_failed_for_a_version_it_never_fetched() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.read_versions(None, "left-pad").await;
    upstream.serve(Serving::Failing);

    let downloaded = registry
        .download(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert!(matches!(
        downloaded,
        Err(PackageReadingUnavailable::UpstreamFailed(_))
    ));
}

#[tokio::test]
async fn answers_its_upstream_failed_for_a_package_it_never_read() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    upstream.serve(Serving::Failing);

    let read = registry
        .reading()
        .versions(
            &registry.caller(None).await,
            &registry.repository(),
            "left-pad",
        )
        .await;

    assert!(matches!(
        read,
        Err(PackageReadingUnavailable::UpstreamFailed(_))
    ));
}

#[tokio::test]
async fn stands_as_serving_from_what_it_holds_once_its_upstream_failed() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.read_versions(None, "left-pad").await;
    upstream.serve(Serving::Failing);

    let _ = registry
        .download(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert!(matches!(
        standing(&registry).await,
        UpstreamStanding::ServingFromCache { .. }
    ));
}

#[tokio::test]
async fn answers_that_its_upstream_limits_requests_with_the_wait_it_asks_for() {
    let upstream = an_upstream().await;
    upstream.serve(Serving::Limiting);
    let registry = mirroring(&upstream).await;

    let downloaded = registry
        .download(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert!(matches!(
        downloaded,
        Err(PackageReadingUnavailable::UpstreamLimited { retry_after })
            if retry_after == Some(std::time::Duration::from_secs(80698))
    ));
}
