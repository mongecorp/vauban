//! The package documents a remote npm repository keeps from its upstream, and when it read each.

use crate::oci::Registry;

use serde_json::json;
use vauban_registry::application::port::UpstreamPackuments;
use vauban_registry::domain::{RepositoryName, UpstreamPackument};
use vauban_registry::infrastructure::postgres::PostgresUpstreamPackuments;

async fn a_remote_npm_repository() -> (Registry, RepositoryName) {
    let name = format!("npmjs/{}", uuid::Uuid::now_v7().simple());
    let registry =
        Registry::declaring_all(&[format!("{name}=registry.npmjs.org;ecosystem=npm")]).await;
    (registry, name.parse().expect("a repository name"))
}

fn left_pad(latest: &str) -> UpstreamPackument {
    UpstreamPackument::new(json!({ "name": "left-pad", "dist-tags": { "latest": latest } }))
}

#[tokio::test]
async fn keeps_a_package_s_upstream_document_with_when_it_was_read() {
    let (registry, repository) = a_remote_npm_repository().await;
    let packuments = PostgresUpstreamPackuments::new(registry.pool());
    let before = time::OffsetDateTime::now_utc();

    packuments
        .keep(&repository, "left-pad", &left_pad("1.0.0"))
        .await
        .expect("the document is kept");

    let kept = packuments
        .kept(&repository, "left-pad")
        .await
        .expect("the documents are readable")
        .expect("a kept document");
    assert_eq!(kept.packument, left_pad("1.0.0"));
    assert!(kept.fetched_at >= before - time::Duration::seconds(1));
}

#[tokio::test]
async fn keeps_the_document_read_last() {
    let (registry, repository) = a_remote_npm_repository().await;
    let packuments = PostgresUpstreamPackuments::new(registry.pool());
    for latest in ["1.0.0", "1.1.0"] {
        packuments
            .keep(&repository, "left-pad", &left_pad(latest))
            .await
            .expect("the document is kept");
    }

    let kept = packuments
        .kept(&repository, "left-pad")
        .await
        .expect("the documents are readable")
        .expect("a kept document");

    assert_eq!(kept.packument, left_pad("1.1.0"));
}

#[tokio::test]
async fn keeps_no_document_of_a_package_never_read() {
    let (registry, repository) = a_remote_npm_repository().await;

    let kept = PostgresUpstreamPackuments::new(registry.pool())
        .kept(&repository, "left-pad")
        .await
        .expect("the documents are readable");

    assert_eq!(kept, None);
}
