//! `/api/artefacts/{digest}/images`: the images a multi-arch image lists, and where each is held.

use crate::oci::{self, OCI_INDEX, Registry};

use std::collections::HashSet;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_registry::application::port::{ReadingError, Repositories, RepositoryReading};
use vauban_registry::application::{IndexedImages, ReadablePlacements};
use vauban_registry::domain::{MOST_LISTED_MANIFESTS, RepositoryId};
use vauban_registry::infrastructure::http::{IndexedImagesApi, indexed_images_router};
use vauban_registry::infrastructure::postgres::{PostgresPlacements, PostgresRepositories};

const SESSION: &str = "vauban_session=a-live-session";

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        let principal = PrincipalId::from_uuid(uuid::Uuid::from_u128(7));
        Ok((cookie_header == SESSION).then(|| Caller::unscoped(principal)))
    }
}

struct Reading(HashSet<RepositoryId>);

impl RepositoryReading for Reading {
    async fn readable(&self, _: &Caller) -> Result<Vec<RepositoryId>, ReadingError> {
        Ok(self.0.iter().copied().collect())
    }

    async fn may_read(&self, _: &Caller, authority: RepositoryId) -> Result<bool, ReadingError> {
        Ok(self.0.contains(&authority))
    }
}

/// The index that lists `entries`.
fn index_of(entries: &[Value]) -> Vec<u8> {
    let index = json!({ "schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": entries });
    serde_json::to_vec(&index).expect("an index serialises")
}

/// An image for two platforms with an attestation of one, held whole where it was pushed; and a
/// remote of that repository, which was asked for the index and one platform.
struct Install {
    registry: Registry,
    pushed: String,
    remote: String,
    amd64: String,
    arm64: String,
    index: String,
    /// What the remote downloads from.
    upstream: String,
}

impl Install {
    async fn start() -> Self {
        let origin = Registry::start().await;
        let amd64 = origin.pushed_manifest("amd64").await;
        let arm64 = origin.pushed_manifest("arm64").await;
        let attestation = origin.pushed_manifest("attestation").await;
        let entry = |digest: &str, architecture: &str| {
            json!({
                "mediaType": oci::OCI_MANIFEST, "digest": digest, "size": 1,
                "platform": { "os": "linux", "architecture": architecture },
            })
        };
        let mut attesting = entry(&attestation.1, "unknown");
        attesting["annotations"] = json!({
            "vnd.docker.reference.type": "attestation-manifest",
            "vnd.docker.reference.digest": amd64.1,
        });
        let index = index_of(&[
            entry(&amd64.1, "amd64"),
            entry(&arm64.1, "arm64"),
            attesting,
        ]);
        let digest = oci::blob_digest(&index);
        let uri = format!("/v2/{}/manifests/latest", origin.name);
        let headers = [("content-type", OCI_INDEX)];
        origin.send(Method::PUT, &uri, &headers, index).await;
        let served = origin.serve().await;
        let upstream = served.repository_url(&origin.name);
        let registry = Registry::mirroring(&upstream).await;
        registry.manifest("latest").await;
        registry.manifest(&amd64.1).await;
        Self {
            pushed: origin.name.clone(),
            remote: registry.name.clone(),
            registry,
            amd64: amd64.1,
            arm64: arm64.1,
            index: digest,
            upstream,
        }
    }

    async fn images(&self, digest: &str, readable: &[&String]) -> (StatusCode, Value) {
        images_of(&self.registry, digest, readable).await
    }
}

/// The images of `digest` in `registry`, for a caller who may read `readable`.
async fn images_of(registry: &Registry, digest: &str, readable: &[&String]) -> (StatusCode, Value) {
    let pool = registry.pool();
    let repositories = PostgresRepositories::new(pool.clone());
    let mut authorities = HashSet::new();
    for name in readable {
        let name = name.parse().expect("a repository name");
        let found = repositories.find(&name).await.expect("an answer");
        authorities.insert(found.expect("a declared repository").authority());
    }
    let router = indexed_images_router(IndexedImagesApi::new(
        IndexedImages {
            placements: ReadablePlacements::new(
                PostgresPlacements::new(pool.clone()),
                PostgresRepositories::new(pool.clone()),
                Reading(authorities),
            ),
            holders: PostgresPlacements::new(pool),
            documents: registry.documents(),
        },
        Session,
    ));
    let request = Request::get(format!("/api/artefacts/{digest}/images"))
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");
    let response = router.oneshot(request).await.expect("an answer");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await;
    let body = serde_json::from_slice(&body.expect("a body")).expect("JSON");
    (status, body)
}

fn read(digest: &str) -> Value {
    json!({ "self": { "method": "GET", "href": format!("/api/artefacts/{digest}") } })
}

#[tokio::test]
async fn are_listed_once_each_with_where_they_are_held_and_where_not() {
    let install = Install::start().await;
    let mut both = [install.pushed.clone(), install.remote.clone()];
    both.sort();

    let (status, body) = install
        .images(&install.index, &[&install.pushed, &install.remote])
        .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "count": 2, "images": [
            {
                "digest": install.amd64, "platform": "linux/amd64",
                "heldIn": both, "notHeldIn": [], "links": read(&install.amd64),
            },
            {
                "digest": install.arm64, "platform": "linux/arm64",
                "heldIn": [install.pushed],
                "notHeldIn": [{ "repository": install.remote, "isDownloadedWhenPulled": true, "upstream": install.upstream }],
                "links": read(&install.arm64),
            },
        ] })
    );
}

#[tokio::test]
async fn tell_nothing_of_a_repository_the_caller_may_not_read() {
    let install = Install::start().await;

    let (_, body) = install.images(&install.index, &[&install.remote]).await;

    assert_eq!(
        body["images"][1],
        json!({
            "digest": install.arm64, "platform": "linux/arm64", "heldIn": [],
            "notHeldIn": [{ "repository": install.remote, "isDownloadedWhenPulled": true, "upstream": install.upstream }],
            "links": {},
        })
    );
}

#[tokio::test]
async fn are_not_downloaded_by_a_repository_that_has_no_upstream() {
    let install = Install::start().await;
    let origin_lacks = install.arm64.parse().expect("a digest");
    let repository = install.pushed.parse().expect("a repository name");
    let deleted = install.registry.manifests();
    vauban_registry::application::port::Manifests::delete(&deleted, &repository, &origin_lacks)
        .await
        .expect("deleted");

    let (_, body) = install.images(&install.index, &[&install.pushed]).await;

    assert_eq!(
        body["images"][1]["notHeldIn"],
        json!([{ "repository": install.pushed, "isDownloadedWhenPulled": false }])
    );
}

#[tokio::test]
async fn are_not_downloaded_by_a_remote_that_is_retired() {
    let install = Install::start().await;
    install.registry.retire_repository(&install.remote).await;

    let (_, answer) = install.images(&install.index, &[&install.remote]).await;

    assert_eq!(
        answer["images"][1]["notHeldIn"],
        json!([{ "repository": install.remote, "isDownloadedWhenPulled": false }])
    );
}

#[tokio::test]
async fn are_none_for_a_single_image_nor_for_an_index_the_caller_may_not_read() {
    let install = Install::start().await;

    let single = install.images(&install.amd64, &[&install.pushed]).await;
    let unreadable = install.images(&install.index, &[]).await;

    assert_eq!(
        (single.0, unreadable.0),
        (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND)
    );
}

#[tokio::test]
async fn are_the_first_of_an_index_that_lists_more_than_are_shown_with_how_many_it_lists() {
    let registry = Registry::start().await;
    let (_, image) = registry.pushed_manifest("image").await;
    let entry = json!({ "mediaType": oci::OCI_MANIFEST, "digest": image, "size": 1 });
    let index = index_of(&vec![entry; MOST_LISTED_MANIFESTS + 1]);
    let digest = oci::blob_digest(&index);
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    let headers = [("content-type", OCI_INDEX)];
    let pushed = registry.send(Method::PUT, &uri, &headers, index).await;
    assert_eq!(pushed.status, StatusCode::CREATED);

    let (_, body) = images_of(&registry, &digest, &[&registry.name]).await;

    let shown = body["images"].as_array().map(Vec::len);
    assert_eq!(shown, Some(MOST_LISTED_MANIFESTS));
    assert_eq!(body["count"], MOST_LISTED_MANIFESTS + 1);
}
