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
use vauban_policy_contract::{Enforcement, PullDecision, PulledArtefact};
use vauban_registry::application::{
    DeprecationRefused, Downloaded, PackageReadingUnavailable, PublishRefused, TaggingRefused,
};
use vauban_registry::contract::UPSTREAM_PACKUMENT_STALE;
use vauban_registry::domain::{ListedVersion, PublishedVersion};
use vauban_storage::contract::Digest;

const LEFT_PAD: &[u8] = b"left-pad 1.0.0";
const CONTRADICTED: &[u8] = b"left-pad 1.1.0";

/// Policy, never asked: the remote does not enforce it.
pub(crate) struct Unenforced;

impl Enforcement for Unenforced {
    async fn on_pull(
        &self,
        _: &str,
        _: uuid::Uuid,
        _: &Digest,
        _: &impl PulledArtefact,
    ) -> PullDecision {
        unreachable!("a repository that does not enforce policy never asks it")
    }
}

/// The paths the fake upstream was asked for, in order.
type Asked = Arc<Mutex<Vec<String>>>;

#[derive(Clone)]
pub(crate) struct Upstream {
    pub(crate) origin: String,
    asked: Asked,
    serving: Arc<Mutex<Serving>>,
}

/// What the fake upstream serves for `left-pad`, as it changes after a first read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Serving {
    /// 1.0.0 and 1.1.0, `latest` at 1.1.0.
    First,
    /// 1.0.0 and 1.1.0, `latest` at 1.0.0.
    Settled,
    /// 1.2.0 published since, `latest` moved to it.
    Published,
    /// 1.0.0 listed with another integrity than its tarball's.
    Diverged,
    /// The package no longer known.
    Gone,
    /// Every request failed.
    Failing,
    /// Every request answered not found, saying when to ask again, as an upstream limiting an
    /// address does.
    Limiting,
}

pub(crate) fn sha512(bytes: &[u8]) -> String {
    format!("sha512-{}", STANDARD.encode(Sha512::digest(bytes)))
}

impl Upstream {
    /// `left-pad` as an npm upstream lists it: 1.0.0 with its tarball's integrity, and 1.1.0
    /// with an integrity its tarball does not match.
    pub(crate) fn serve(&self, serving: Serving) {
        *self.serving.lock().expect("the state is not poisoned") = serving;
    }

    fn serving(&self) -> Serving {
        *self.serving.lock().expect("the state is not poisoned")
    }

    fn left_pad(&self) -> Value {
        let tarball = |version: &str| format!("{}/left-pad/-/left-pad-{version}.tgz", self.origin);
        let mut document = self.first_left_pad();
        match self.serving() {
            Serving::Published => {
                document["dist-tags"]["latest"] = json!("1.2.0");
                document["versions"]["1.2.0"] = json!({
                    "name": "left-pad",
                    "version": "1.2.0",
                    "dist": { "tarball": tarball("1.2.0"), "integrity": sha512(b"left-pad 1.2.0") }
                });
                document["time"]["1.2.0"] = json!("2016-04-01T08:00:00.000Z");
            }
            Serving::Settled => document["dist-tags"]["latest"] = json!("1.0.0"),
            Serving::Diverged => {
                document["versions"]["1.0.0"]["dist"]["integrity"] = json!(sha512(b"rewritten"));
            }
            Serving::First | Serving::Gone | Serving::Failing | Serving::Limiting => {}
        }
        document
    }

    fn first_left_pad(&self) -> Value {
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
    match (upstream.serving(), path.as_str()) {
        (Serving::Failing, _) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        (Serving::Limiting, _) => (
            StatusCode::NOT_FOUND,
            [(axum::http::header::RETRY_AFTER, "80698")],
        )
            .into_response(),
        (Serving::Gone, "/left-pad") => StatusCode::NOT_FOUND.into_response(),
        (_, path) => answer_path(&upstream, path),
    }
}

fn answer_path(upstream: &Upstream, path: &str) -> Response {
    match path {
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
        serving: Arc::new(Mutex::new(Serving::First)),
    };
    let router = Router::new().fallback(answer).with_state(upstream.clone());
    tokio::spawn(async move { axum::serve(listener, router).await });
    upstream
}

/// A registry declaring one remote npm repository that pulls through from `upstream`.
pub(crate) async fn mirroring(upstream: &Upstream) -> Registry {
    let name = format!("npmjs/{}", uuid::Uuid::now_v7().simple());
    Registry::declaring_all(&[format!("{name}={};ecosystem=npm", upstream.origin)]).await
}

#[tokio::test]
async fn refuses_for_good_a_version_that_would_take_the_remote_past_its_quota() {
    let upstream = an_upstream().await;
    let name = format!("npmjs/{}", uuid::Uuid::now_v7().simple());
    let declaration = format!("{name}={};ecosystem=npm;quota=4", upstream.origin);
    let registry = Registry::declaring_all(&[declaration]).await;

    let downloaded = registry
        .download(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert!(matches!(
        downloaded,
        Err(PackageReadingUnavailable::PastQuota)
    ));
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
async fn ingests_a_tarball_it_pulled_through_as_the_package_it_fetched_it_under() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;

    let ingested = registry.ingested(&crate::oci::blob_digest(LEFT_PAD)).await;
    assert_eq!(
        ingested
            .iter()
            .filter(|event| event["repository"] == json!(registry.name))
            .map(|event| event["held_as"].clone())
            .collect::<Vec<_>>(),
        [json!({ "ecosystem": "npm", "namespace": null, "name": "left-pad", "version": "1.0.0" })]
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

/// The kept document of `left-pad`, read an hour ago.
pub(crate) async fn aged(registry: &Registry) {
    sqlx::query(
        "UPDATE upstream_packument SET fetched_at = now() - interval '1 hour'
          WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
    )
    .bind(&registry.name)
    .execute(&registry.pool())
    .await
    .expect("the document was read an hour ago");
}

async fn refreshes_asked(registry: &Registry) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE topic = $1 AND payload->>'repository' = $2",
    )
    .bind(UPSTREAM_PACKUMENT_STALE)
    .bind(&registry.name)
    .fetch_one(&registry.pool())
    .await
    .expect("the outbox is readable")
}

fn versions_of(listed: &[ListedVersion]) -> Vec<&str> {
    listed
        .iter()
        .map(|version| version.version.as_str())
        .collect()
}

#[tokio::test]
async fn answers_a_read_of_a_stale_document_from_it_and_asks_a_worker_to_read_it_again() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.read_versions(None, "left-pad").await;
    aged(&registry).await;
    upstream.serve(Serving::Published);

    let listed = registry.read_versions(None, "left-pad").await;

    assert_eq!(versions_of(&listed), ["1.0.0", "1.1.0"]);
    assert_eq!(upstream.asked(), ["/left-pad"]);
    assert_eq!(refreshes_asked(&registry).await, 1);
}

#[tokio::test]
async fn lists_what_its_upstream_added_once_a_worker_has_read_it_again() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.read_versions(None, "left-pad").await;
    aged(&registry).await;
    upstream.serve(Serving::Published);

    registry.refreshed_packument("left-pad").await;

    let listed = registry.read_versions(None, "left-pad").await;
    assert_eq!(versions_of(&listed), ["1.0.0", "1.1.0", "1.2.0"]);
    assert_eq!(
        registry.read_tags(None, "left-pad").await.get("latest"),
        Some(&"1.2.0".to_owned())
    );
}

#[tokio::test]
async fn keeps_what_it_lists_when_its_upstream_no_longer_knows_the_package() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.read_versions(None, "left-pad").await;
    aged(&registry).await;
    upstream.serve(Serving::Gone);

    registry.refreshed_packument("left-pad").await;

    let listed = registry.read_versions(None, "left-pad").await;
    assert_eq!(versions_of(&listed), ["1.0.0", "1.1.0"]);
}

#[tokio::test]
async fn keeps_what_it_lists_and_asks_no_refresh_before_the_interval_when_one_fails() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.read_versions(None, "left-pad").await;
    aged(&registry).await;
    registry.read_versions(None, "left-pad").await;
    upstream.serve(Serving::Failing);

    registry.refreshed_packument("left-pad").await;

    let listed = registry.read_versions(None, "left-pad").await;
    assert_eq!(versions_of(&listed), ["1.0.0", "1.1.0"]);
    assert_eq!(refreshes_asked(&registry).await, 1);
}

#[tokio::test]
async fn keeps_a_held_version_as_held_and_records_another_integrity_its_upstream_lists() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;
    aged(&registry).await;
    upstream.serve(Serving::Diverged);

    registry.refreshed_packument("left-pad").await;

    let listed = registry.read_versions(None, "left-pad").await;
    assert_eq!(listed[0].integrity, sha512(LEFT_PAD));
    let diverged: Vec<String> = sqlx::query_scalar(
        "SELECT d.upstream_integrity FROM package_version_divergence d
           JOIN repository r ON r.id = d.repository_id WHERE r.name = $1",
    )
    .bind(&registry.name)
    .fetch_all(&registry.pool())
    .await
    .expect("the divergences are readable");
    assert_eq!(diverged, [sha512(b"rewritten")]);
}

#[tokio::test]
async fn reads_its_upstream_again_once_however_often_the_refresh_is_delivered() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.read_versions(None, "left-pad").await;
    aged(&registry).await;

    registry.refreshed_packument("left-pad").await;
    registry.refreshed_packument("left-pad").await;

    assert_eq!(upstream.asked(), ["/left-pad", "/left-pad"]);
}

/// A retired remote of `upstream`, holding 1.0.0 of `left-pad` and having read what it lists.
async fn retired_holding_one(upstream: &Upstream) -> Registry {
    let registry = mirroring(upstream).await;
    registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;
    registry.retire().await;
    registry
}

#[tokio::test]
async fn once_retired_serves_the_tarball_it_holds() {
    let upstream = an_upstream().await;
    let registry = retired_holding_one(&upstream).await;

    let downloaded = registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert!(matches!(downloaded, Downloaded::Served(_)));
}

#[tokio::test]
async fn once_retired_lists_the_versions_it_holds_alone() {
    let upstream = an_upstream().await;
    let registry = retired_holding_one(&upstream).await;

    let listed = registry.read_versions(None, "left-pad").await;

    let versions: Vec<_> = listed.into_iter().map(|version| version.version).collect();
    assert_eq!(versions, ["1.0.0"]);
}

#[tokio::test]
async fn once_retired_names_no_dist_tag_of_a_version_it_does_not_hold() {
    let upstream = an_upstream().await;
    let registry = retired_holding_one(&upstream).await;

    let tags = registry.read_tags(None, "left-pad").await;

    assert_eq!(tags, BTreeMap::new());
}

#[tokio::test]
async fn once_retired_names_the_dist_tags_of_the_versions_it_holds() {
    let upstream = an_upstream().await;
    upstream.serve(Serving::Settled);
    let registry = retired_holding_one(&upstream).await;

    let tags = registry.read_tags(None, "left-pad").await;

    assert_eq!(
        tags,
        BTreeMap::from([("latest".to_owned(), "1.0.0".to_owned())])
    );
}

#[tokio::test]
async fn once_retired_finds_nothing_it_does_not_hold_and_asks_its_upstream_nothing() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.retire().await;

    let listed = registry.read_versions(None, "left-pad").await;
    let downloaded = registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert_eq!(listed, []);
    assert!(matches!(downloaded, Downloaded::NotKept));
    assert_eq!(upstream.asked(), Vec::<String>::new());
}

#[tokio::test]
async fn once_retired_asks_no_worker_to_read_a_stale_document_again() {
    let upstream = an_upstream().await;
    let registry = retired_holding_one(&upstream).await;
    aged(&registry).await;

    registry.read_versions(None, "left-pad").await;

    assert_eq!(refreshes_asked(&registry).await, 0);
}

#[tokio::test]
async fn back_in_service_pulls_through_again() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;
    registry.retire().await;
    registry.unretire().await;

    let downloaded = registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert!(matches!(downloaded, Downloaded::Served(_)));
}
