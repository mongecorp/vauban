//! Reads ask whether the reader may read the repository, on every request (VFR-22, VADR-009);
//! pushes wait for registry tokens (4.3).

mod oci;

use axum::http::{Method, StatusCode};
use oci::{Readable, Registry};

fn named(prefix: &str) -> String {
    format!("{prefix}/{}", uuid::Uuid::now_v7().simple())
}

/// A repository holding one image tagged `1.0`, which nobody may read.
async fn unreadable() -> (Registry, String, String) {
    let name = named("guarded");
    let guarded = Registry::guarded(std::slice::from_ref(&name), &[]).await;
    let (_, digest) = guarded.pushed_manifest_into(&name, "1.0").await;
    (guarded, name, digest)
}

#[tokio::test]
async fn refuses_to_serve_a_manifest_nobody_may_read() {
    let (registry, name, _) = unreadable().await;

    let answer = registry
        .send(
            Method::GET,
            &format!("/v2/{name}/manifests/1.0"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer.error_code().as_deref(), Some("UNAUTHORIZED"));
}

#[tokio::test]
async fn refuses_to_say_whether_a_manifest_nobody_may_read_exists() {
    let (registry, name, _) = unreadable().await;

    let answer = registry
        .send(
            Method::HEAD,
            &format!("/v2/{name}/manifests/1.0"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refuses_to_serve_a_blob_of_a_repository_nobody_may_read() {
    let name = named("guarded");
    let guarded = Registry::guarded(std::slice::from_ref(&name), &[]).await;
    guarded.pushed_manifest_into(&name, "1.0").await;
    let config = guarded.empty_config().await;

    let answer = guarded
        .send(
            Method::GET,
            &format!("/v2/{name}/blobs/{config}"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refuses_to_list_the_tags_of_a_repository_nobody_may_read() {
    let (registry, name, _) = unreadable().await;

    let answer = registry
        .send(
            Method::GET,
            &format!("/v2/{name}/tags/list"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refuses_to_list_the_referrers_in_a_repository_nobody_may_read() {
    let (registry, name, digest) = unreadable().await;

    let answer = registry
        .send(
            Method::GET,
            &format!("/v2/{name}/referrers/{digest}"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn serves_whoever_may_read_the_repository() {
    let name = named("guarded");
    let guarded = Registry::guarded(std::slice::from_ref(&name), &[&name]).await;
    guarded.pushed_manifest_into(&name, "1.0").await;

    let answer = guarded
        .send(
            Method::GET,
            &format!("/v2/{name}/manifests/1.0"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn asks_on_every_read() {
    let name = named("guarded");
    let guarded = Registry::guarded(std::slice::from_ref(&name), &[&name]).await;
    guarded.pushed_manifest_into(&name, "1.0").await;
    let uri = format!("/v2/{name}/manifests/1.0");

    let before = guarded.read_checks();
    guarded.send(Method::GET, &uri, &[], Vec::new()).await;
    guarded.send(Method::GET, &uri, &[], Vec::new()).await;

    assert_eq!(guarded.read_checks() - before, 2);
}

#[tokio::test]
async fn serves_a_pull_when_authorisation_cannot_answer() {
    let name = named("guarded");
    let undecided = Registry::declaring_all(std::slice::from_ref(&name))
        .await
        .deciding(Readable::Undecidable);
    undecided.pushed_manifest_into(&name, "1.0").await;

    let answer = undecided
        .send(
            Method::GET,
            &format!("/v2/{name}/manifests/1.0"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn a_push_is_not_yet_asked_about() {
    let name = named("guarded");
    let guarded = Registry::guarded(std::slice::from_ref(&name), &[]).await;

    let (manifest, _) = guarded.pushed_manifest_into(&name, "1.0").await;

    assert!(!manifest.is_empty());
    assert_eq!(guarded.read_checks(), 0);
}

#[tokio::test]
async fn a_virtual_repository_resolves_only_through_members_the_reader_may_read() {
    let prefix = named("group");
    let declarations = [
        format!("{prefix}/all=[{prefix}/first+{prefix}/second]"),
        format!("{prefix}/first/app"),
        format!("{prefix}/second/app"),
    ];
    let readable = [format!("{prefix}/all"), format!("{prefix}/second/app")];
    let guarded = Registry::guarded(
        &declarations,
        &readable.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .await;
    guarded
        .pushed_manifest_into(&format!("{prefix}/first/app"), "1.0")
        .await;
    let (_, second) = guarded
        .pushed_manifest_into(&format!("{prefix}/second/app"), "1.0")
        .await;

    let answer = guarded
        .send(
            Method::GET,
            &format!("/v2/{prefix}/all/app/manifests/1.0"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.header("docker-content-digest"),
        Some(second.as_str())
    );
}
