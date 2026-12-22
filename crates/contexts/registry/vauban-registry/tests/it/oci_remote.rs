//! Remote repositories: pull-through of an upstream, kept durable from then on.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::Registry;

#[tokio::test]
async fn pulls_a_manifest_through_from_its_upstream_on_first_request() {
    let upstream = Registry::start().await;
    let (manifest, digest) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    let response = mirror.manifest("v1").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.header("docker-content-digest"),
        Some(digest.as_str())
    );
    assert_eq!(response.body, manifest);
}

#[tokio::test]
async fn pulls_a_manifest_through_by_digest() {
    let upstream = Registry::start().await;
    let (manifest, digest) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    let response = mirror.manifest(&digest).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, manifest);
}

#[tokio::test]
async fn keeps_every_layer_of_a_manifest_it_pulled_through() {
    let upstream = Registry::start().await;
    let (layer, _) = upstream.stored_blob(512).await;
    upstream.pushed_manifest_over(&layer, "v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    assert!(mirror.holds_blob(&layer).await);
}

#[tokio::test]
async fn serves_what_it_pulled_through_once_the_upstream_is_gone() {
    let upstream = Registry::start().await;
    let (manifest, _) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    served.stop();
    let response = mirror.manifest("v1").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, manifest);
}

#[tokio::test]
async fn answers_manifest_unknown_for_what_its_upstream_does_not_hold() {
    let upstream = Registry::start().await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    let response = mirror.manifest("never-pushed").await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), Some("MANIFEST_UNKNOWN".to_owned()));
}

#[tokio::test]
async fn refuses_a_push_to_a_remote_repository() {
    let upstream = Registry::start().await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    let uri = format!("/v2/{}/blobs/uploads/", mirror.name);
    let response = mirror.send(Method::POST, &uri, &[], Vec::new()).await;
    assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.error_code(), Some("UNSUPPORTED".to_owned()));
}

#[tokio::test]
async fn pulls_through_any_image_below_a_remote_of_a_whole_registry() {
    let upstream = Registry::start().await;
    let (manifest, _) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.registry_url()).await;
    let response = mirror.manifest_below(&upstream.name, "v1").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, manifest);
}

#[tokio::test]
async fn keeps_serving_an_image_below_a_remote_once_the_upstream_is_gone() {
    let upstream = Registry::start().await;
    let (manifest, _) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.registry_url()).await;
    mirror.manifest_below(&upstream.name, "v1").await;
    served.stop();
    let response = mirror.manifest_below(&upstream.name, "v1").await;
    assert_eq!(response.body, manifest);
}

#[tokio::test]
async fn answers_name_unknown_below_a_local_repository() {
    let registry = Registry::start().await;
    let response = registry.manifest_below("nested", "v1").await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), Some("NAME_UNKNOWN".to_owned()));
}

#[tokio::test]
async fn keeps_serving_the_cached_manifest_when_the_upstream_moves_its_tag() {
    let upstream = Registry::start().await;
    let (cached, _) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    upstream.pushed_manifest("v1").await;
    let response = mirror.manifest("v1").await;
    assert_eq!(response.body, cached);
}

#[tokio::test]
async fn records_an_upstream_tag_that_moved_away_from_what_it_cached() {
    let upstream = Registry::start().await;
    let (_, cached) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    mirror.manifest("v1").await;
    let divergences = mirror.divergences_eventually("v1").await;
    assert_eq!(divergences, vec![(cached, moved)]);
}

#[tokio::test]
async fn signs_in_to_an_upstream_that_asks_for_a_bearer_token() {
    let upstream = Registry::start().await;
    let (manifest, _) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve_behind_bearer_auth("robot", "s3cret").await;
    let credentials = oci::docker_config(&served.host(), "robot", "s3cret");
    let mirror =
        Registry::mirroring_with(&served.repository_url(&upstream.name), &credentials).await;
    let response = mirror.manifest("v1").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, manifest);
}

#[tokio::test]
async fn refuses_an_upstream_manifest_larger_than_a_push_may_be() {
    let served = oci::upstream_serving_a_manifest_of(5 * 1024 * 1024).await;
    let mirror = Registry::mirroring(&served.repository_url("any")).await;
    let response = mirror.manifest("v1").await;
    assert_eq!(response.error_code(), Some("MANIFEST_INVALID".to_owned()));
}

#[tokio::test]
async fn refuses_an_upstream_index_nested_deeper_than_four_indexes() {
    let served = oci::upstream_serving_indexes_nested(5).await;
    let mirror = Registry::mirroring(&served.repository_url("any")).await;
    let response = mirror.manifest("deep").await;
    assert_eq!(response.error_code(), Some("MANIFEST_INVALID".to_owned()));
}

#[tokio::test]
async fn refuses_an_upstream_index_listing_more_than_a_thousand_manifests() {
    let served = oci::upstream_serving_an_index_listing(1001).await;
    let mirror = Registry::mirroring(&served.repository_url("any")).await;
    let response = mirror.manifest("wide").await;
    assert_eq!(response.error_code(), Some("MANIFEST_INVALID".to_owned()));
}

#[tokio::test]
async fn keeps_an_upstream_index_listing_a_thousand_manifests() {
    let served = oci::upstream_serving_an_index_listing(1000).await;
    let mirror = Registry::mirroring(&served.repository_url("any")).await;
    let response = mirror.manifest("wide").await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{:?}",
        response.error_code()
    );
}

#[tokio::test]
async fn keeps_an_upstream_index_nested_four_indexes_deep() {
    let served = oci::upstream_serving_indexes_nested(4).await;
    let mirror = Registry::mirroring(&served.repository_url("any")).await;
    let response = mirror.manifest("deep").await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{:?}",
        response.error_code()
    );
}

#[tokio::test]
async fn sends_no_credentials_to_a_token_realm_on_another_host() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let tokens = oci::TokenService::start().await;
    let served = upstream.serve_behind_token_service(&tokens).await;
    let credentials = oci::docker_config(&served.host(), "robot", "s3cret");
    let mirror =
        Registry::mirroring_with(&served.repository_url(&upstream.name), &credentials).await;
    mirror.manifest("v1").await;
    assert_eq!(tokens.authorizations(), [String::new()].into());
}

#[tokio::test]
async fn signs_in_at_a_token_realm_with_the_credentials_kept_for_its_host() {
    let upstream = Registry::start().await;
    let (manifest, _) = upstream.pushed_manifest("v1").await;
    let tokens = oci::TokenService::start().await;
    let served = upstream.serve_behind_token_service(&tokens).await;
    let credentials = oci::docker_config(&tokens.host(), "robot", "s3cret");
    let mirror =
        Registry::mirroring_with(&served.repository_url(&upstream.name), &credentials).await;
    let response = mirror.manifest("v1").await;
    assert_eq!(response.body, manifest);
    assert_eq!(
        tokens.authorizations(),
        [format!("Basic {}", oci::base64("robot:s3cret"))].into()
    );
}

#[tokio::test]
async fn refuses_an_upstream_token_answer_past_its_bound() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve_behind_a_token_answer_of(1024 * 1024).await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    let response = mirror.manifest("v1").await;
    assert_eq!(response.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn passes_on_the_upstreams_rate_limit_without_retrying() {
    let upstream = Registry::start().await;
    let served = upstream.serve_rate_limited("30").await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    let response = mirror.manifest("v1").await;
    assert_eq!(response.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.header("retry-after"), Some("30"));
    assert_eq!(response.error_code(), Some("TOOMANYREQUESTS".to_owned()));
    assert_eq!(served.requests(), 1, "one request, no retry");
}

#[tokio::test]
async fn a_repository_kept_below_a_remote_answers_to_the_remote_declared() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let image = upstream.name.strip_prefix("push/").expect("below push/");
    let remote = format!("remote/{}", uuid::Uuid::now_v7().simple());
    let mirror =
        Registry::declaring_all(&[format!("{remote}={}/push", served.registry_url())]).await;

    mirror
        .send(
            Method::GET,
            &format!("/v2/{remote}/{image}/manifests/v1"),
            &[],
            Vec::new(),
        )
        .await;

    let declared = mirror.kept(&remote).await.expect("the declared remote");
    let below = mirror
        .kept(&format!("{remote}/{image}"))
        .await
        .expect("kept on pull");
    assert_eq!(below.authority(), declared.id());
}

#[tokio::test]
async fn a_pull_through_records_its_upstream_reached() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;

    mirror.manifest("v1").await;

    assert_eq!(mirror.upstream_recorded().await, (true, false));
}

#[tokio::test]
async fn an_upstream_holding_nothing_under_a_reference_was_still_reached() {
    let upstream = Registry::start().await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;

    mirror.manifest("never-pushed").await;

    assert_eq!(mirror.upstream_recorded().await, (true, false));
}

#[tokio::test]
async fn a_pull_through_the_upstream_cannot_answer_records_it_failed() {
    let upstream = Registry::start().await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    served.stop();

    mirror.manifest("v1").await;

    assert_eq!(mirror.upstream_recorded().await, (false, true));
}

#[tokio::test]
async fn answers_bad_gateway_for_a_pull_through_the_upstream_cannot_answer() {
    let upstream = Registry::start().await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    served.stop();

    let response = mirror.manifest("v1").await;

    assert_eq!(
        (response.status, response.error_code()),
        (StatusCode::BAD_GATEWAY, Some("UNKNOWN".to_owned()))
    );
}
