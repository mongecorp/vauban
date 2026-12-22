//! A remote npm repository pulls through from its upstream: a package's document read once and
//! kept, each tarball fetched once, checked against the integrity upstream lists, and held.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha512};
use time::macros::datetime;

use crate::oci::Registry;
use vauban_policy_contract::{Enforcement, PullDecision, PushTime};
use vauban_registry::application::{
    DeprecationRefused, Downloaded, PublishRefused, TaggingRefused,
};
use vauban_registry::domain::PublishedVersion;
use vauban_storage::contract::Digest;

const LEFT_PAD: &[u8] = b"left-pad 1.0.0";
const CONTRADICTED: &[u8] = b"left-pad 1.1.0";

/// Policy, never asked: the remote does not enforce it.
pub(crate) struct Unenforced;

impl Enforcement for Unenforced {
    async fn on_pull(&self, _: &str, _: uuid::Uuid, _: &Digest, _: &impl PushTime) -> PullDecision {
        unreachable!("a repository that does not enforce policy never asks it")
    }
}

/// The paths the fake upstream was asked for, in order.
type Asked = Arc<Mutex<Vec<String>>>;

#[derive(Clone)]
pub(crate) struct Upstream {
    pub(crate) origin: String,
    asked: Asked,
}

pub(crate) fn sha512(bytes: &[u8]) -> String {
    format!("sha512-{}", STANDARD.encode(Sha512::digest(bytes)))
}

impl Upstream {
    /// `left-pad` as an npm upstream lists it: 1.0.0 with its tarball's integrity, and 1.1.0
    /// with an integrity its tarball does not match.
    fn left_pad(&self) -> Value {
        let tarball = |version: &str| format!("{}/left-pad/-/left-pad-{version}.tgz", self.origin);
        json!({
            "name": "left-pad",
            "dist-tags": { "latest": "1.1.0" },
            "versions": {
                "1.0.0": {
                    "name": "left-pad",
                    "version": "1.0.0",
                    "dist": { "tarball": tarball("1.0.0"), "integrity": sha512(LEFT_PAD) }
                },
                "1.1.0": {
                    "name": "left-pad",
                    "version": "1.1.0",
                    "dist": { "tarball": tarball("1.1.0"), "integrity": sha512(b"another") }
                }
            },
            "time": {
                "1.0.0": "2016-03-23T19:20:17.000Z",
                "1.1.0": "2016-03-24T08:00:00.000Z"
            }
        })
    }

    pub(crate) fn asked(&self) -> Vec<String> {
        self.asked
            .lock()
            .expect("the record is not poisoned")
            .clone()
    }
}

async fn answer(State(upstream): State<Upstream>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    upstream
        .asked
        .lock()
        .expect("the record is not poisoned")
        .push(path.clone());
    match path.as_str() {
        "/left-pad" => axum::Json(upstream.left_pad()).into_response(),
        "/left-pad/-/left-pad-1.0.0.tgz" => LEFT_PAD.to_vec().into_response(),
        "/left-pad/-/left-pad-1.1.0.tgz" => CONTRADICTED.to_vec().into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(crate) async fn an_upstream() -> Upstream {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let upstream = Upstream {
        origin: format!("http://{}", listener.local_addr().expect("a bound address")),
        asked: Arc::default(),
    };
    let router = Router::new().fallback(answer).with_state(upstream.clone());
    tokio::spawn(async move { axum::serve(listener, router).await });
    upstream
}

/// A registry declaring one remote npm repository that pulls through from `upstream`.
async fn mirroring(upstream: &Upstream) -> Registry {
    let name = format!("npmjs/{}", uuid::Uuid::now_v7().simple());
    Registry::declaring_all(&[format!("{name}={};ecosystem=npm", upstream.origin)]).await
}

#[tokio::test]
async fn lists_the_versions_its_upstream_lists_for_a_package_it_never_read() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    let listed = registry.read_versions(None, "left-pad").await;

    assert_eq!(
        listed
            .iter()
            .map(|version| (version.version.as_str(), version.integrity.as_str()))
            .collect::<Vec<_>>(),
        [
            ("1.0.0", sha512(LEFT_PAD).as_str()),
            ("1.1.0", sha512(b"another").as_str())
        ]
    );
}

#[tokio::test]
async fn asks_its_upstream_for_a_package_once_however_often_it_is_read() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    registry.read_versions(None, "left-pad").await;
    registry.read_versions(None, "left-pad").await;

    assert_eq!(upstream.asked(), ["/left-pad"]);
}

#[tokio::test]
async fn names_the_dist_tags_its_upstream_lists() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    let tags = registry.read_tags(None, "left-pad").await;

    assert_eq!(
        tags.into_iter().collect::<Vec<_>>(),
        [("latest".to_owned(), "1.1.0".to_owned())]
    );
}

#[tokio::test]
async fn serves_a_tarball_its_upstream_holds_once_its_integrity_matches() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    let downloaded = registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert!(matches!(downloaded, Downloaded::Served(_)));
}

#[tokio::test]
async fn holds_a_tarball_it_pulled_through_as_published_when_its_upstream_says() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;

    let held = registry.kept_version("left-pad", "1.0.0").await;
    assert_eq!(
        held.map(|kept| (kept.integrity, kept.published_at)),
        Some((sha512(LEFT_PAD), datetime!(2016-03-23 19:20:17 UTC)))
    );
}

#[tokio::test]
async fn asks_its_upstream_for_a_tarball_once_however_often_it_is_downloaded() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    for _ in 0..2 {
        registry
            .downloaded(None, "left-pad", "1.0.0", Unenforced)
            .await;
    }

    assert_eq!(
        upstream.asked(),
        ["/left-pad", "/left-pad/-/left-pad-1.0.0.tgz"]
    );
}

#[tokio::test]
async fn holds_nothing_of_a_tarball_whose_integrity_its_upstream_contradicts() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    let downloaded = registry
        .download(None, "left-pad", "1.1.0", Unenforced)
        .await;

    assert!(downloaded.is_err());
    assert_eq!(registry.kept_version("left-pad", "1.1.0").await, None);
}

#[tokio::test]
async fn keeps_nothing_of_a_version_its_upstream_does_not_list() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    let downloaded = registry
        .downloaded(None, "left-pad", "9.9.9", Unenforced)
        .await;

    assert!(matches!(downloaded, Downloaded::NotKept));
}

#[tokio::test]
async fn refuses_a_publication_into_a_remote() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    let published = PublishedVersion {
        package: "left-pad".to_owned(),
        version: "9.0.0".to_owned(),
        tarball: b"left-pad 9.0.0".to_vec(),
        integrity: sha512(b"left-pad 9.0.0"),
        metadata: json!({ "name": "left-pad", "version": "9.0.0" }),
        tags: vec!["latest".to_owned()],
    };

    let refused = registry.published(None, published).await;

    assert!(matches!(refused, Err(PublishRefused::NotLocal(_))));
}

#[tokio::test]
async fn refuses_to_point_a_tag_in_a_remote() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    let refused = registry
        .tagging()
        .set(
            &registry.caller(None).await,
            &registry.repository(),
            "left-pad",
            "stable",
            "1.0.0",
        )
        .await;

    assert!(matches!(refused, Err(TaggingRefused::NotLocal(_))));
}

#[tokio::test]
async fn refuses_to_deprecate_a_version_in_a_remote() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    let deprecated = BTreeMap::from([("1.0.0".to_owned(), Some("use 2.0.0".to_owned()))]);

    let refused = registry
        .deprecation()
        .deprecate(
            &registry.caller(None).await,
            &registry.repository(),
            "left-pad",
            &deprecated,
        )
        .await;

    assert!(matches!(refused, Err(DeprecationRefused::NotLocal(_))));
}
