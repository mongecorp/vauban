//! The package documents a remote npm repository keeps from its upstream, and when it read each.

use crate::oci::Registry;

use std::time::Duration;

use serde_json::json;
use vauban_registry::application::port::{PackumentPart, UpstreamPackuments};
use vauban_registry::contract::UPSTREAM_PACKUMENT_STALE;
use vauban_registry::domain::{RepositoryName, UpstreamPackument};
use vauban_registry::infrastructure::postgres::PostgresUpstreamPackuments;

async fn a_remote_npm_repository() -> (Registry, RepositoryName) {
    let name = format!("npmjs/{}", uuid::Uuid::now_v7().simple());
    let registry =
        Registry::declaring_all(&[format!("{name}=registry.npmjs.org;ecosystem=npm")]).await;
    (registry, name.parse().expect("a repository name"))
}

const LEASE: Duration = Duration::from_secs(300);

fn left_pad(latest: &str) -> UpstreamPackument {
    UpstreamPackument::new(
        json!({ "name": "left-pad", "dist-tags": { "latest": latest } }).to_string(),
    )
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
        .kept(&repository, "left-pad", PackumentPart::Whole)
        .await
        .expect("the documents are readable")
        .expect("a kept document");
    assert_eq!(kept.packument.dist_tags(), left_pad("1.0.0").dist_tags());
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
        .kept(&repository, "left-pad", PackumentPart::Whole)
        .await
        .expect("the documents are readable")
        .expect("a kept document");

    assert_eq!(kept.packument.dist_tags(), left_pad("1.1.0").dist_tags());
}

#[tokio::test]
async fn keeps_no_document_of_a_package_never_read() {
    let (registry, repository) = a_remote_npm_repository().await;

    let kept = PostgresUpstreamPackuments::new(registry.pool())
        .kept(&repository, "left-pad", PackumentPart::Whole)
        .await
        .expect("the documents are readable");

    assert_eq!(kept, None);
}

#[tokio::test]
async fn reads_of_a_kept_document_the_part_asked_for_alone() {
    let (registry, repository) = a_remote_npm_repository().await;
    let packuments = PostgresUpstreamPackuments::new(registry.pool());
    let listed = |version: &str| json!({ "dist": { "tarball": format!("https://registry.npmjs.org/{version}.tgz") } });
    let document = json!({
        "dist-tags": { "latest": "1.1.0" },
        "versions": { "1.0.0": listed("1.0.0"), "1.1.0": listed("1.1.0") },
        "time": { "1.0.0": "2016-03-23T19:20:17.000Z" }
    });
    packuments
        .keep(
            &repository,
            "left-pad",
            &UpstreamPackument::new(document.to_string()),
        )
        .await
        .expect("the document is kept");
    let read = async |part| {
        let kept = packuments.kept(&repository, "left-pad", part).await;
        kept.expect("the documents are readable")
            .expect("a kept document")
            .packument
    };

    let version = read(PackumentPart::Version("1.0.0")).await;
    let unlisted = read(PackumentPart::Version("9.9.9")).await;
    let tags = read(PackumentPart::DistTags).await;

    let whole = UpstreamPackument::new(document.to_string());
    let published_at = |packument: &UpstreamPackument| {
        packument
            .version("1.0.0")
            .map(|listed| (listed.tarball, listed.published_at))
    };
    assert_eq!(published_at(&version), published_at(&whole));
    assert_eq!(version.versions().len(), 1);
    assert_eq!(unlisted.version("9.9.9"), None);
    assert_eq!(tags.dist_tags(), whole.dist_tags());
    assert_eq!(tags.versions(), []);
}

/// How many refreshes of `package` the outbox holds for `repository`.
async fn refreshes_asked(registry: &Registry, repository: &RepositoryName, package: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM outbox
          WHERE topic = $1 AND payload->>'repository' = $2 AND payload->>'package' = $3",
    )
    .bind(UPSTREAM_PACKUMENT_STALE)
    .bind(repository.to_string())
    .bind(package)
    .fetch_one(&registry.pool())
    .await
    .expect("the outbox is readable")
}

const INTERVAL: Duration = Duration::from_secs(600);

/// A remote holding `left-pad`'s document as read last at `1.0.0`, an hour ago.
async fn keeping_left_pad() -> (Registry, RepositoryName, PostgresUpstreamPackuments) {
    let (registry, repository) = a_remote_npm_repository().await;
    let packuments = PostgresUpstreamPackuments::new(registry.pool());
    packuments
        .keep(&repository, "left-pad", &left_pad("1.0.0"))
        .await
        .expect("the document is kept");
    sqlx::query(
        "UPDATE upstream_packument SET fetched_at = now() - interval '1 hour'
          WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
    )
    .bind(repository.to_string())
    .execute(&registry.pool())
    .await
    .expect("the document was read an hour ago");
    (registry, repository, packuments)
}

#[tokio::test]
async fn asks_one_refresh_however_many_stale_reads_ask_at_once() {
    let (registry, repository, packuments) = keeping_left_pad().await;
    let packuments = std::sync::Arc::new(packuments);

    let asks: Vec<_> = (0..20)
        .map(|_| {
            let (packuments, repository) = (packuments.clone(), repository.clone());
            tokio::spawn(async move {
                packuments
                    .ask_refresh(&repository, "left-pad", INTERVAL)
                    .await
                    .expect("the refresh is asked")
            })
        })
        .collect();
    for ask in asks {
        ask.await.expect("the ask finishes");
    }

    assert_eq!(refreshes_asked(&registry, &repository, "left-pad").await, 1);
}

#[tokio::test]
async fn asks_no_refresh_of_a_document_read_within_the_interval() {
    let (registry, repository) = a_remote_npm_repository().await;
    let packuments = PostgresUpstreamPackuments::new(registry.pool());
    packuments
        .keep(&repository, "left-pad", &left_pad("1.0.0"))
        .await
        .expect("the document is kept");

    packuments
        .ask_refresh(&repository, "left-pad", INTERVAL)
        .await
        .expect("the refresh is asked");

    assert_eq!(refreshes_asked(&registry, &repository, "left-pad").await, 0);
}

#[tokio::test]
async fn gives_a_refresh_to_one_of_two_workers_claiming_it_at_once() {
    let (_registry, repository, packuments) = keeping_left_pad().await;

    let (first, second) = tokio::join!(
        packuments.claim_refresh(&repository, "left-pad", INTERVAL, LEASE),
        packuments.claim_refresh(&repository, "left-pad", INTERVAL, LEASE),
    );

    let claimed = [first, second]
        .into_iter()
        .map(|claim| claim.expect("the claim answers"))
        .filter(Option::is_some)
        .count();
    assert_eq!(claimed, 1);
}

#[tokio::test]
async fn gives_no_refresh_of_a_document_read_within_the_interval() {
    let (registry, repository) = a_remote_npm_repository().await;
    let packuments = PostgresUpstreamPackuments::new(registry.pool());
    packuments
        .keep(&repository, "left-pad", &left_pad("1.0.0"))
        .await
        .expect("the document is kept");

    let claim = packuments
        .claim_refresh(&repository, "left-pad", INTERVAL, LEASE)
        .await
        .expect("the claim answers");

    assert_eq!(claim, None);
}

#[tokio::test]
async fn keeps_the_newer_document_when_a_refresh_read_from_an_older_one_finishes_late() {
    let (_registry, repository, packuments) = keeping_left_pad().await;
    let claimed = packuments
        .claim_refresh(&repository, "left-pad", INTERVAL, LEASE)
        .await
        .expect("the claim answers")
        .expect("a refresh to make");
    packuments
        .keep(&repository, "left-pad", &left_pad("2.0.0"))
        .await
        .expect("a newer document is kept");

    let refreshed = packuments
        .refreshed(&repository, "left-pad", &left_pad("1.1.0"), claimed)
        .await
        .expect("the refresh answers");

    assert!(!refreshed);
    let kept = packuments
        .kept(&repository, "left-pad", PackumentPart::Whole)
        .await
        .expect("the documents are readable")
        .expect("a kept document");
    assert_eq!(kept.packument.dist_tags(), left_pad("2.0.0").dist_tags());
}

#[tokio::test]
async fn gives_a_released_refresh_to_the_next_worker() {
    let (_registry, repository, packuments) = keeping_left_pad().await;
    packuments
        .claim_refresh(&repository, "left-pad", INTERVAL, LEASE)
        .await
        .expect("the claim answers")
        .expect("a refresh to make");

    packuments
        .release_refresh(&repository, "left-pad")
        .await
        .expect("the refresh is released");

    let claim = packuments
        .claim_refresh(&repository, "left-pad", INTERVAL, LEASE)
        .await
        .expect("the claim answers");
    assert!(claim.is_some());
}

#[tokio::test]
async fn records_a_divergence_once_however_often_it_is_seen() {
    let (registry, repository, packuments) = keeping_left_pad().await;

    for _ in 0..2 {
        packuments
            .record_divergence(&repository, "left-pad", "1.0.0", "sha512-other")
            .await
            .expect("the divergence is recorded");
    }

    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM package_version_divergence d
           JOIN repository r ON r.id = d.repository_id
          WHERE r.name = $1 AND d.package = 'left-pad' AND d.version = '1.0.0'",
    )
    .bind(repository.to_string())
    .fetch_one(&registry.pool())
    .await
    .expect("the divergences are readable");
    assert_eq!(recorded, 1);
}
