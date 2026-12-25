//! A remote's tag is trusted for an interval: past it, a pull by tag is answered from what the
//! remote holds, and a worker asks the upstream, once, where the tag points now.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use serde_json::json;
use vauban_outbox::Handler;
use vauban_policy_contract::{
    DenialReference, Enforcement, HeldArtefact, PullDecision, PulledArtefact, Refusal, RefusalKind,
    VerdictState, VerdictStates, VerdictStatesUnavailable,
};
use vauban_registry::application::port::{
    JsonDocumentError, JsonDocuments, Manifests, ReadThrough, TagUpstream, TagUpstreamError,
};
use vauban_registry::application::{TagRefreshes, UpstreamTagRefresh};
use vauban_registry::contract::UPSTREAM_TAG_STALE;
use vauban_registry::domain::{TagName, Upstream};
use vauban_registry::infrastructure::postgres::{PostgresManifests, PostgresRepositories};
use vauban_registry::infrastructure::upstream::HttpUpstream;
use vauban_registry::infrastructure::upstream_tag_events::UpstreamTagStaleHandler;
use vauban_storage::contract::Digest;
use vauban_telemetry::Label;

use crate::oci::{self, Accounted, Registry, Served};

const INTERVAL: Duration = Duration::from_secs(600);

/// An upstream holding `v1`, and a remote of it that pulled `v1` once; the digest it holds.
async fn mirrored() -> (Registry, Registry, Served, String) {
    let upstream = Registry::start().await;
    let (_, held) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name))
        .await
        .refreshing_tags_after(Some(INTERVAL));
    mirror.manifest("v1").await;
    (upstream, mirror, served, held)
}

/// What `mirror` knows of where `v1` points upstream, an hour old.
async fn aged(mirror: &Registry) {
    aged_in(mirror, &mirror.name).await;
}

/// What `registry` knows of where `v1` of `repository` points upstream, an hour old.
async fn aged_in(registry: &Registry, repository: &str) {
    for aging in [
        "UPDATE tag SET updated_at = updated_at - interval '1 hour'
          WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
        "UPDATE upstream_tag SET checked_at = checked_at - interval '1 hour',
                refresh_asked_at = refresh_asked_at - interval '1 hour',
                retry_after = retry_after - interval '1 hour'
          WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
    ] {
        sqlx::query(aging)
            .bind(repository)
            .execute(&registry.pool())
            .await
            .expect("what the remote knows is an hour older");
    }
}

async fn refreshes_asked(mirror: &Registry) -> i64 {
    refreshes_asked_in(mirror, &mirror.name).await
}

async fn refreshes_asked_in(registry: &Registry, repository: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE topic = $1 AND payload->>'repository' = $2",
    )
    .bind(UPSTREAM_TAG_STALE)
    .bind(repository)
    .fetch_one(&registry.pool())
    .await
    .expect("the outbox is readable")
}

/// Where `mirror` last learnt that its upstream's `v1` points.
async fn learnt(mirror: &Registry) -> Option<String> {
    sqlx::query_scalar(
        "SELECT upstream_digest FROM upstream_tag
          WHERE repository_id = (SELECT id FROM repository WHERE name = $1) AND tag = 'v1'",
    )
    .bind(&mirror.name)
    .fetch_optional(&mirror.pool())
    .await
    .expect("the upstream tags are readable")
    .flatten()
}

/// Has a worker handle the ask about `v1` of `mirror`, asking `upstream`.
async fn delivered_to<U: TagUpstream>(mirror: &Registry, upstream: U) -> Arc<TagRefreshes> {
    delivered_every(mirror, upstream, Some(INTERVAL)).await
}

async fn delivered_every<U: TagUpstream>(
    mirror: &Registry,
    upstream: U,
    interval: Option<Duration>,
) -> Arc<TagRefreshes> {
    delivered_judging(mirror, upstream, interval, VerdictState::Pending).await
}

/// Has a worker handle the ask about `v1` of `mirror`, asking `upstream` every `interval`, the
/// image it names judged `judged`.
async fn delivered_judging<U: TagUpstream>(
    mirror: &Registry,
    upstream: U,
    interval: Option<Duration>,
    judged: VerdictState,
) -> Arc<TagRefreshes> {
    delivered_judging_in(mirror, &mirror.name, upstream, interval, judged).await
}

/// The same, for `v1` of `repository` in `mirror`.
async fn delivered_judging_in<U: TagUpstream>(
    mirror: &Registry,
    repository: &str,
    upstream: U,
    interval: Option<Duration>,
    judged: VerdictState,
) -> Arc<TagRefreshes> {
    let refreshes = Arc::new(TagRefreshes::default());
    let pool = mirror.pool();
    let handler = UpstreamTagStaleHandler::new(
        PostgresRepositories::new(pool.clone()),
        PostgresManifests::new(pool),
        mirror.trail(),
        UpstreamTagRefresh {
            upstream,
            interval,
            fetches: mirror.remote_fetches(),
            verdicts: Judged(judged),
            documents: mirror.documents(),
            refreshes: refreshes.clone(),
        },
    );
    let stale = json!({ "repository": repository, "tag": "v1" });
    handler.handle(&stale).await.expect("the ask is handled");
    refreshes
}

/// Has a worker handle the ask about `v1` of `mirror`, the image its upstream names judged
/// `judged`.
async fn delivered_judged(mirror: &Registry, judged: VerdictState) -> Arc<TagRefreshes> {
    delivered_judging(mirror, HttpUpstream::new(), Some(INTERVAL), judged).await
}

/// Refuses the pull of `digest`, as policy would a non-compliant image, and serves every other.
struct RefusingOnly {
    digest: String,
}

impl Enforcement for RefusingOnly {
    async fn on_pull(
        &self,
        _: &str,
        _: uuid::Uuid,
        digest: &Digest,
        _: &impl PulledArtefact,
    ) -> PullDecision {
        if digest.to_string() != self.digest {
            return PullDecision::Serve;
        }
        PullDecision::Refuse(Refusal {
            kind: RefusalKind::NonCompliant,
            reference: DenialReference::new("dn_0000".to_owned()),
            rule: "no-critical".to_owned(),
            rule_author: "alice".to_owned(),
            rule_author_name: None,
            rule_modified_at: time::macros::datetime!(2026-12-01 09:00 UTC),
            advisory: Some("CVE-2026-1234".to_owned()),
            component: None,
            path: None,
            explanation: None,
        })
    }
}

/// Each image judged as `judged` names it, every other pending.
struct JudgedEach(Vec<(String, VerdictState)>);

impl VerdictStates for JudgedEach {
    async fn of(
        &self,
        held: &[HeldArtefact],
    ) -> Result<Vec<VerdictState>, VerdictStatesUnavailable> {
        let state_of = |digest: &str| {
            let judged = self.0.iter().find(|(judged, _)| judged == digest);
            judged.map_or(VerdictState::Pending, |(_, state)| *state)
        };
        Ok(held.iter().map(|held| state_of(&held.digest)).collect())
    }
}

/// The digests of an index `origin` tags `v1`, listing a new image for amd64 and one for arm64.
struct Indexed {
    index: String,
    amd64: String,
    arm64: String,
}

async fn indexed(origin: &Registry) -> Indexed {
    let mut listed = Vec::new();
    let mut digests = Vec::new();
    for architecture in ["amd64", "arm64"] {
        let (bytes, digest) = origin.pushed_manifest(architecture).await;
        listed.push(json!({
            "mediaType": oci::OCI_MANIFEST, "digest": digest, "size": bytes.len(),
            "platform": { "architecture": architecture, "os": "linux" },
        }));
        digests.push(digest);
    }
    let index = serde_json::to_vec(&json!({
        "schemaVersion": 2, "mediaType": oci::OCI_INDEX, "manifests": listed,
    }))
    .expect("an index serialises");
    let uri = format!("/v2/{}/manifests/v1", origin.name);
    origin
        .send(
            Method::PUT,
            &uri,
            &[("content-type", oci::OCI_INDEX)],
            index.clone(),
        )
        .await;
    Indexed {
        index: oci::blob_digest(&index),
        amd64: digests.remove(0),
        arm64: digests.remove(0),
    }
}

impl Indexed {
    fn image_for(&self, architecture: &str) -> &str {
        if architecture == "amd64" {
            &self.amd64
        } else {
            &self.arm64
        }
    }
}

/// An upstream tagging an index `v1`, and a remote of it holding that index and its images for
/// `platforms_held`; the remote, and what the upstream tags `v1` now.
async fn mirrored_index(platforms_held: &[&str]) -> (Served, Registry, Indexed) {
    let upstream = Registry::start().await;
    let before = indexed(&upstream).await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name))
        .await
        .refreshing_tags_after(Some(INTERVAL));
    mirror.manifest("v1").await;
    for architecture in platforms_held {
        mirror.manifest(before.image_for(architecture)).await;
    }
    let now = indexed(&upstream).await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    (served, mirror, now)
}

/// Has a worker handle the ask about `v1` of `mirror`, judging each image as `judged` says.
async fn delivered_judging_each(
    mirror: &Registry,
    judged: Vec<(String, VerdictState)>,
) -> Arc<TagRefreshes> {
    delivered_reading(mirror, judged, mirror.documents()).await
}

/// The same, reading what an index lists from `documents`.
async fn delivered_reading(
    mirror: &Registry,
    judged: Vec<(String, VerdictState)>,
    documents: impl JsonDocuments + 'static,
) -> Arc<TagRefreshes> {
    let refreshes = Arc::new(TagRefreshes::default());
    let pool = mirror.pool();
    let handler = UpstreamTagStaleHandler::new(
        PostgresRepositories::new(pool.clone()),
        PostgresManifests::new(pool),
        mirror.trail(),
        UpstreamTagRefresh {
            upstream: HttpUpstream::new(),
            interval: Some(INTERVAL),
            fetches: mirror.remote_fetches(),
            verdicts: JudgedEach(judged),
            documents,
            refreshes: refreshes.clone(),
        },
    );
    let stale = json!({ "repository": mirror.name, "tag": "v1" });
    handler.handle(&stale).await.expect("the ask is handled");
    refreshes
}

/// The documents `mirror` holds, the one under `digest` unreadable.
struct UnreadableAt<D> {
    digest: String,
    documents: D,
}

impl<D: JsonDocuments> JsonDocuments for UnreadableAt<D> {
    async fn read(
        &self,
        digest: &Digest,
        at_most: usize,
    ) -> Result<Option<Vec<u8>>, JsonDocumentError> {
        if digest.to_string() == self.digest {
            return Err(JsonDocumentError("the store cannot be read".into()));
        }
        self.documents.read(digest, at_most).await
    }

    async fn declared_type(
        &self,
        digest: &Digest,
        at_most: u64,
    ) -> Result<ReadThrough, JsonDocumentError> {
        self.documents.declared_type(digest, at_most).await
    }
}

/// Pushes to `origin`, tagged `v1`, an index listing a new image for each of `platforms`; its
/// digest, and theirs.
async fn index_of(origin: &Registry, platforms: &[serde_json::Value]) -> (String, Vec<String>) {
    let mut listed = Vec::new();
    let mut digests = Vec::new();
    for platform in platforms {
        let (bytes, digest) = origin.pushed_manifest("image").await;
        listed.push(json!({
            "mediaType": oci::OCI_MANIFEST, "digest": digest, "size": bytes.len(),
            "platform": platform,
        }));
        digests.push(digest);
    }
    let index = serde_json::to_vec(&json!({
        "schemaVersion": 2, "mediaType": oci::OCI_INDEX, "manifests": listed,
    }))
    .expect("an index serialises");
    origin.pushed_index("v1", &index).await;
    (oci::blob_digest(&index), digests)
}

/// A remote holding an index of `before` and the first image it lists, while its upstream tags
/// `v1` an index of `now` instead; the remote, the index before, and what the index now lists.
async fn mirrored_index_of(
    before: &[serde_json::Value],
    now: &[serde_json::Value],
) -> (Served, Registry, String, Vec<String>) {
    let upstream = Registry::start().await;
    let (held, listed_before) = index_of(&upstream, before).await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name))
        .await
        .refreshing_tags_after(Some(INTERVAL));
    mirror.manifest("v1").await;
    mirror.manifest(&listed_before[0]).await;
    let (_, listed_now) = index_of(&upstream, now).await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    (served, mirror, held, listed_now)
}

/// The digest a pull was answered with.
fn tagged(pulled: &oci::Response) -> Option<&str> {
    pulled.header("docker-content-digest")
}

async fn holds(mirror: &Registry, digest: &str) -> bool {
    let digest = digest.parse().expect("a digest");
    let kept = mirror.manifests().kept(&mirror.repository(), &digest).await;
    kept.expect("the manifests are readable").is_some()
}

/// Every image judged as one.
struct Judged(VerdictState);

impl VerdictStates for Judged {
    async fn of(
        &self,
        held: &[HeldArtefact],
    ) -> Result<Vec<VerdictState>, VerdictStatesUnavailable> {
        Ok(held.iter().map(|_| self.0).collect())
    }
}

async fn delivered(mirror: &Registry) {
    delivered_to(mirror, HttpUpstream::new()).await;
}

/// An upstream that limits requests, asking for a wait of `retry_after`.
struct Limiting {
    retry_after: Duration,
}

impl TagUpstream for Limiting {
    async fn points_to(
        &self,
        _: &Upstream,
        _: &TagName,
    ) -> Result<Option<Digest>, TagUpstreamError> {
        Err(TagUpstreamError::Limited {
            retry_after: Some(self.retry_after),
        })
    }
}

/// An upstream that fails every ask, counting them.
#[derive(Clone, Default)]
struct Failing {
    asked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl TagUpstream for Failing {
    async fn points_to(
        &self,
        _: &Upstream,
        _: &TagName,
    ) -> Result<Option<Digest>, TagUpstreamError> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(TagUpstreamError::Failed("the upstream is down".into()))
    }
}

/// An upstream naming `moved` once another worker has answered first.
struct AnsweredMeanwhile {
    pool: sqlx::PgPool,
    repository: String,
    moved: Digest,
}

impl TagUpstream for AnsweredMeanwhile {
    async fn points_to(
        &self,
        _: &Upstream,
        _: &TagName,
    ) -> Result<Option<Digest>, TagUpstreamError> {
        sqlx::query(
            "UPDATE upstream_tag SET checked_at = now()
              WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
        )
        .bind(&self.repository)
        .execute(&self.pool)
        .await
        .expect("another worker answered");
        Ok(Some(self.moved.clone()))
    }
}

async fn divergences(mirror: &Registry) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM upstream_divergence
          WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
    )
    .bind(&mirror.name)
    .fetch_one(&mirror.pool())
    .await
    .expect("the divergences are readable")
}

#[tokio::test]
async fn answers_a_tag_pulled_past_the_interval_from_what_it_holds_and_asks_a_worker_once() {
    let (upstream, mirror, served, held) = mirrored().await;
    upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    let asked_upstream = served.requests();

    let first = mirror.manifest("v1").await;
    let second = mirror.manifest("v1").await;

    assert_eq!(
        [
            first.header("docker-content-digest"),
            second.header("docker-content-digest")
        ],
        [Some(held.as_str()); 2]
    );
    assert_eq!(served.requests(), asked_upstream);
    assert_eq!(refreshes_asked(&mirror).await, 1);
}

#[tokio::test]
async fn asks_for_a_tag_resolved_by_head() {
    let (_, mirror, _, _) = mirrored().await;
    aged(&mirror).await;

    let uri = format!("/v2/{}/manifests/v1", mirror.name);
    let headed = mirror.send(Method::HEAD, &uri, &[], Vec::new()).await;

    assert_eq!(headed.status, StatusCode::OK);
    assert_eq!(refreshes_asked(&mirror).await, 1);
}

#[tokio::test]
async fn asks_nothing_for_a_pull_by_digest() {
    let (_, mirror, _, held) = mirrored().await;
    aged(&mirror).await;

    mirror.manifest(&held).await;

    assert_eq!(refreshes_asked(&mirror).await, 0);
}

#[tokio::test]
async fn asks_nothing_for_a_tag_within_the_interval() {
    let (_, mirror, _, _) = mirrored().await;

    mirror.manifest("v1").await;

    assert_eq!(refreshes_asked(&mirror).await, 0);
}

#[tokio::test]
async fn asks_nothing_for_a_remote_declared_immutable() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let name = format!("remote/{}", uuid::Uuid::now_v7().simple());
    let declaration = format!("{name}={};immutable", served.repository_url(&upstream.name));
    let mirror = Registry::declaring_all(&[declaration])
        .await
        .refreshing_tags_after(Some(INTERVAL));
    mirror.manifest("v1").await;
    aged(&mirror).await;

    mirror.manifest("v1").await;

    assert_eq!(refreshes_asked(&mirror).await, 0);
}

#[tokio::test]
async fn asks_nothing_when_tags_are_never_refreshed() {
    let (_, mirror, _, _) = mirrored().await;
    let mirror = mirror.refreshing_tags_after(None);
    aged(&mirror).await;

    mirror.manifest("v1").await;

    assert_eq!(refreshes_asked(&mirror).await, 0);
}

#[tokio::test]
async fn asks_the_upstream_nothing_on_a_worker_that_never_refreshes_tags() {
    let (_, mirror, served, _) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    let asked_upstream = served.requests();

    delivered_every(&mirror, HttpUpstream::new(), None).await;

    assert_eq!(served.requests(), asked_upstream);
}

#[tokio::test]
async fn records_where_the_upstream_moved_a_tag_and_keeps_serving_the_image_held() {
    let (upstream, mirror, _, held) = mirrored().await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    delivered(&mirror).await;

    assert_eq!(learnt(&mirror).await, Some(moved.clone()));
    assert_eq!(
        mirror.divergences_eventually("v1").await,
        [(held.clone(), moved)]
    );
    let pulled = mirror.manifest("v1").await;
    assert_eq!(pulled.header("docker-content-digest"), Some(held.as_str()));
}

#[tokio::test]
async fn asks_the_upstream_once_however_often_the_ask_is_delivered() {
    let (_, mirror, served, _) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    let asked_upstream = served.requests();

    delivered(&mirror).await;
    delivered(&mirror).await;

    assert_eq!(served.requests(), asked_upstream + 1);
}

#[tokio::test]
async fn serves_the_image_held_and_asks_again_after_the_interval_when_the_upstream_is_down() {
    let (_, mirror, served, held) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    served.stop();

    delivered(&mirror).await;
    let pulled = mirror.manifest("v1").await;
    let asked_within = refreshes_asked(&mirror).await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    assert_eq!(pulled.header("docker-content-digest"), Some(held.as_str()));
    assert_eq!([asked_within, refreshes_asked(&mirror).await], [1, 2]);
}

#[tokio::test]
async fn asks_a_limiting_upstream_again_no_sooner_than_it_says() {
    let (_, mirror, _, _) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    let limiting = Limiting {
        retry_after: Duration::from_secs(2 * 3600),
    };

    delivered_to(&mirror, limiting).await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    assert_eq!(refreshes_asked(&mirror).await, 1);
}

#[tokio::test]
async fn learns_where_a_tag_points_from_the_manifest_when_the_upstream_names_no_digest() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve_naming_no_digest_on_head().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name))
        .await
        .refreshing_tags_after(Some(INTERVAL));
    mirror.manifest("v1").await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    delivered(&mirror).await;

    assert_eq!(learnt(&mirror).await, Some(moved));
}

#[tokio::test]
async fn asks_nothing_for_a_tag_of_a_retired_remote() {
    let (_, mirror, _, _) = mirrored().await;
    aged(&mirror).await;
    mirror.retire().await;

    mirror.manifest("v1").await;

    assert_eq!(refreshes_asked(&mirror).await, 0);
}

#[tokio::test]
async fn asks_the_upstream_nothing_for_a_remote_retired_after_the_ask() {
    let (_, mirror, served, _) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    mirror.retire().await;
    let asked_upstream = served.requests();

    delivered(&mirror).await;

    assert_eq!(served.requests(), asked_upstream);
}

#[tokio::test]
async fn asks_a_failing_upstream_once_however_often_the_ask_is_delivered() {
    let (_, mirror, _, _) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    let failing = Failing::default();

    delivered_to(&mirror, failing.clone()).await;
    delivered_to(&mirror, failing.clone()).await;

    assert_eq!(failing.asked.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn records_no_move_from_an_answer_that_came_after_another() {
    let (upstream, mirror, _, _) = mirrored().await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    let late = AnsweredMeanwhile {
        pool: mirror.pool(),
        repository: mirror.name.clone(),
        moved: moved.parse().expect("a digest"),
    };

    delivered_to(&mirror, late).await;

    assert_eq!(learnt(&mirror).await, None);
    assert_eq!(divergences(&mirror).await, 0);
}

#[tokio::test]
async fn forgets_what_it_learnt_of_a_tag_once_the_image_under_it_is_deleted() {
    let (upstream, mirror, _, held) = mirrored().await;
    upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    delivered(&mirror).await;

    let uri = format!("/v2/{}/manifests/{held}", mirror.name);
    let deleted = mirror.send(Method::DELETE, &uri, &[], Vec::new()).await;

    assert_eq!(deleted.status, StatusCode::ACCEPTED);
    assert_eq!(learnt(&mirror).await, None);
}

#[tokio::test]
async fn moves_a_tag_its_upstream_moved_once_the_new_image_is_judged() {
    let (upstream, mirror, _, _) = mirrored().await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    delivered_judged(&mirror, VerdictState::Compliant).await;

    let pulled = mirror.manifest("v1").await;
    assert_eq!(pulled.header("docker-content-digest"), Some(moved.as_str()));
}

#[tokio::test]
async fn keeps_the_image_before_pullable_by_its_digest_once_the_tag_moved() {
    let (upstream, mirror, _, held) = mirrored().await;
    upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    delivered_judged(&mirror, VerdictState::Compliant).await;

    assert_eq!(mirror.manifest(&held).await.status, StatusCode::OK);
}

#[tokio::test]
async fn moves_a_tag_onto_a_new_image_policy_refuses() {
    let (upstream, mirror, _, _) = mirrored().await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    delivered_judged(&mirror, VerdictState::NonCompliant).await;

    let pulled = mirror.manifest("v1").await;
    assert_eq!(pulled.header("docker-content-digest"), Some(moved.as_str()));
}

#[tokio::test]
async fn keeps_the_tag_where_it_is_while_the_new_image_is_not_judged() {
    let (upstream, mirror, _, held) = mirrored().await;
    upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    delivered_judged(&mirror, VerdictState::Pending).await;

    let pulled = mirror.manifest("v1").await;
    assert_eq!(pulled.header("docker-content-digest"), Some(held.as_str()));
}

#[tokio::test]
async fn keeps_the_tag_where_it_is_where_the_evaluation_of_the_new_image_was_given_up() {
    let (upstream, mirror, _, held) = mirrored().await;
    upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    delivered_judged(&mirror, VerdictState::GivenUp).await;

    let pulled = mirror.manifest("v1").await;
    assert_eq!(pulled.header("docker-content-digest"), Some(held.as_str()));
}

#[tokio::test]
async fn moves_the_tag_after_the_interval_once_the_new_image_is_judged_by_then() {
    let (upstream, mirror, _, _) = mirrored().await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    delivered_judged(&mirror, VerdictState::Pending).await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    delivered_judged(&mirror, VerdictState::Compliant).await;

    let pulled = mirror.manifest("v1").await;
    assert_eq!(pulled.header("docker-content-digest"), Some(moved.as_str()));
}

#[tokio::test]
async fn accounts_for_a_tag_that_followed_its_upstream() {
    let (upstream, mirror, _, _) = mirrored().await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    delivered_judged(&mirror, VerdictState::Compliant).await;

    let followed = Accounted::TagFollowedUpstream {
        repository: mirror.name.clone(),
        tag: "v1".to_owned(),
        digest: moved,
    };
    assert!(mirror.accounted().contains(&followed));
}

#[tokio::test]
async fn refuses_a_pull_of_the_tag_once_it_moved_onto_an_image_policy_refuses() {
    let (upstream, mirror, _, _) = mirrored().await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    delivered_judged(&mirror, VerdictState::NonCompliant).await;
    let refusing = RefusingOnly {
        digest: moved.clone(),
    };
    let mirror = mirror.enforced_by(refusing).await;

    let pulled = mirror.manifest("v1").await;

    assert_eq!(pulled.status, StatusCode::FORBIDDEN);
    let refused = Accounted::PullRefused {
        repository: mirror.name.clone(),
        digest: moved,
        refusal: "dn_0000".to_owned(),
    };
    assert!(mirror.accounted().contains(&refused));
}

#[tokio::test]
async fn moves_a_tag_once_however_often_the_ask_is_delivered() {
    let (upstream, mirror, _, _) = mirrored().await;
    upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    delivered_judged(&mirror, VerdictState::Compliant).await;
    delivered_judged(&mirror, VerdictState::Compliant).await;

    let followed = mirror
        .accounted()
        .into_iter()
        .filter(|accounted| matches!(accounted, Accounted::TagFollowedUpstream { .. }))
        .count();
    let moves = mirror
        .manifests()
        .tag_history(&mirror.repository(), &"v1".parse().expect("a tag"))
        .await
        .expect("the tag history is readable")
        .len();
    assert_eq!([followed, moves], [1, 2]);
}

#[tokio::test]
async fn moves_a_tag_onto_a_new_image_judged_unevaluable() {
    let (upstream, mirror, _, _) = mirrored().await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    delivered_judged(&mirror, VerdictState::Unevaluable).await;

    let pulled = mirror.manifest("v1").await;
    assert_eq!(pulled.header("docker-content-digest"), Some(moved.as_str()));
}

#[tokio::test]
async fn moves_a_tag_on_an_index_once_the_image_it_lists_for_a_platform_held_is_judged() {
    let (_served, mirror, now) = mirrored_index(&["amd64"]).await;

    delivered_judging_each(&mirror, vec![(now.amd64.clone(), VerdictState::Compliant)]).await;

    let pulled = mirror.manifest("v1").await;
    assert_eq!(
        pulled.header("docker-content-digest"),
        Some(now.index.as_str())
    );
}

#[tokio::test]
async fn keeps_a_tag_on_an_index_while_the_image_for_a_platform_held_is_pending() {
    let (_served, mirror, now) = mirrored_index(&["amd64"]).await;

    delivered_judging_each(
        &mirror,
        vec![(now.index.clone(), VerdictState::Unevaluable)],
    )
    .await;

    let pulled = mirror.manifest("v1").await;
    assert_ne!(
        pulled.header("docker-content-digest"),
        Some(now.index.as_str())
    );
}

#[tokio::test]
async fn moves_a_tag_on_an_index_at_once_where_no_platform_was_held() {
    let (_served, mirror, now) = mirrored_index(&[]).await;

    delivered_judging_each(&mirror, Vec::new()).await;

    let pulled = mirror.manifest("v1").await;
    assert_eq!(
        pulled.header("docker-content-digest"),
        Some(now.index.as_str())
    );
}

#[tokio::test]
async fn fetches_for_an_index_only_the_images_of_the_platforms_held() {
    let (_served, mirror, now) = mirrored_index(&["amd64"]).await;

    delivered_judging_each(&mirror, vec![(now.amd64.clone(), VerdictState::Compliant)]).await;

    assert_eq!(
        [
            holds(&mirror, &now.amd64).await,
            holds(&mirror, &now.arm64).await
        ],
        [true, false]
    );
}

#[tokio::test]
async fn fetches_for_an_index_the_images_of_every_platform_held_in_one_refresh() {
    let (_served, mirror, now) = mirrored_index(&["amd64", "arm64"]).await;

    delivered_judging_each(&mirror, Vec::new()).await;

    assert_eq!(
        [
            holds(&mirror, &now.amd64).await,
            holds(&mirror, &now.arm64).await
        ],
        [true, true]
    );
}

#[tokio::test]
async fn waits_on_an_index_for_the_image_of_a_platform_held_whether_or_not_its_variant_is_written()
{
    let arm64 = |platform: serde_json::Value| vec![platform];
    let (_served, mirror, held, _) = mirrored_index_of(
        &arm64(json!({ "architecture": "arm64", "os": "linux", "variant": "v8" })),
        &arm64(json!({ "architecture": "arm64", "os": "linux" })),
    )
    .await;

    delivered_judging_each(&mirror, Vec::new()).await;

    assert_eq!(tagged(&mirror.manifest("v1").await), Some(held.as_str()));
}

#[tokio::test]
async fn waits_on_an_index_for_every_image_it_lists_for_a_platform_held() {
    let windows = json!({ "architecture": "amd64", "os": "windows" });
    let (_served, mirror, held, now) = mirrored_index_of(
        std::slice::from_ref(&windows),
        &[windows.clone(), windows.clone()],
    )
    .await;

    delivered_judging_each(&mirror, vec![(now[0].clone(), VerdictState::Compliant)]).await;

    assert_eq!(tagged(&mirror.manifest("v1").await), Some(held.as_str()));
}

#[tokio::test]
async fn waits_on_an_index_for_the_images_it_lists_without_a_platform_where_one_such_was_held() {
    let amd64 = json!({ "architecture": "amd64", "os": "linux" });
    let (_served, mirror, held, now) = mirrored_index_of(
        &[serde_json::Value::Null, amd64.clone()],
        &[amd64, serde_json::Value::Null],
    )
    .await;

    delivered_judging_each(&mirror, vec![(now[0].clone(), VerdictState::Compliant)]).await;

    assert_eq!(tagged(&mirror.manifest("v1").await), Some(held.as_str()));
}

#[tokio::test]
async fn keeps_a_tag_on_an_index_while_the_index_it_names_cannot_be_read() {
    let (_served, mirror, now) = mirrored_index(&["amd64"]).await;
    let held = tagged(&mirror.manifest("v1").await).map(str::to_owned);
    let unreadable = UnreadableAt {
        digest: held.clone().expect("the remote tags v1"),
        documents: mirror.documents(),
    };

    delivered_reading(&mirror, Vec::new(), unreadable).await;

    assert_ne!(
        tagged(&mirror.manifest("v1").await),
        Some(now.index.as_str())
    );
}

#[tokio::test]
async fn keeps_the_tag_and_lets_the_delivery_go_while_the_new_image_is_still_downloading() {
    let upstream = Registry::start().await;
    let (_, held) = upstream.pushed_manifest("v1").await;
    let (served, blobs) = upstream.serve_holding_blobs_back().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name))
        .await
        .refreshing_tags_after(Some(INTERVAL));
    mirror.manifest("v1").await;
    upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    blobs.hold();

    let delivering = delivered_judged(&mirror, VerdictState::Compliant);
    let delivered = tokio::time::timeout(Duration::from_secs(30), delivering).await;

    blobs.release();
    assert!(delivered.is_ok(), "the delivery waited on the download");
    let pulled = mirror.manifest("v1").await;
    assert_eq!(pulled.header("docker-content-digest"), Some(held.as_str()));
}

/// An upstream tagging `v1`, a remote of it holding `v1`, and a virtual repository over that
/// remote declared `member_rules`; the registry, the remote's and the virtual's names, and the
/// digest `v1` names upstream now.
async fn mirrored_through_a_virtual(
    member_rules: &str,
) -> (Registry, Served, String, String, String) {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let prefix = format!("group{}", uuid::Uuid::now_v7().simple());
    let (virtual_name, member) = (format!("{prefix}/all"), format!("{prefix}/hub"));
    let registry = Registry::declaring_all(&[
        format!("{virtual_name}=[{member}]"),
        format!(
            "{member}={}{member_rules}",
            served.repository_url(&upstream.name)
        ),
    ])
    .await
    .refreshing_tags_after(Some(INTERVAL));
    registry.manifest_in(&virtual_name, "v1").await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged_in(&registry, &member).await;
    registry.manifest_in(&virtual_name, "v1").await;
    (registry, served, virtual_name, member, moved)
}

#[tokio::test]
async fn answers_a_pull_through_a_virtual_repository_with_what_its_member_s_tag_now_names() {
    let (registry, _served, virtual_name, member, moved) = mirrored_through_a_virtual("").await;

    delivered_judging_in(
        &registry,
        &member,
        HttpUpstream::new(),
        Some(INTERVAL),
        VerdictState::Compliant,
    )
    .await;

    let pulled = registry.manifest_in(&virtual_name, "v1").await;
    assert_eq!(pulled.header("docker-content-digest"), Some(moved.as_str()));
}

#[tokio::test]
async fn asks_nothing_through_a_virtual_repository_of_a_member_declared_immutable() {
    let (registry, _served, _, member, _) = mirrored_through_a_virtual(";immutable").await;

    assert_eq!(refreshes_asked_in(&registry, &member).await, 0);
}

#[tokio::test]
async fn asks_for_the_member_that_answered_a_pull_through_a_virtual_repository() {
    let (registry, _served, _, member, _) = mirrored_through_a_virtual("").await;

    assert_eq!(refreshes_asked_in(&registry, &member).await, 1);
}

/// A remote declared with `rules` whose `v1` followed its upstream; the image it left, and the
/// one `v1` names now.
async fn followed_in_a_remote_retaining(rules: &str) -> (Registry, String, String) {
    let upstream = Registry::start().await;
    let (_, left) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let name = format!("remote/{}", uuid::Uuid::now_v7().simple());
    let declaration = format!("{name}={};{rules}", served.repository_url(&upstream.name));
    let mirror = Registry::declaring_all(&[declaration])
        .await
        .refreshing_tags_after(Some(INTERVAL));
    mirror.manifest("v1").await;
    let (_, followed) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    delivered_judged(&mirror, VerdictState::Compliant).await;
    (mirror, left, followed)
}

/// The manifests retention expired from `mirror`, as its trail heard them.
fn expired(mirror: &Registry) -> Vec<String> {
    let accounted = mirror.accounted().into_iter();
    accounted
        .filter_map(|accounted| match accounted {
            Accounted::ManifestExpired { digest, .. } => Some(digest),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn keeps_the_image_a_tag_left_while_it_is_younger_than_the_grace() {
    let _turn = crate::retention::ONE_AT_A_TIME.lock().await;
    let (mirror, _, _) = followed_in_a_remote_retaining("keep-last=1").await;

    mirror.apply_retention().await;

    assert_eq!(expired(&mirror), Vec::<String>::new());
}

#[tokio::test]
async fn expires_the_image_a_tag_left_once_older_than_the_grace_where_tagged_ones_take_the_places()
{
    let _turn = crate::retention::ONE_AT_A_TIME.lock().await;
    let (mirror, left, _) = followed_in_a_remote_retaining("keep-last=1").await;
    mirror.backdate(&left, 2).await;

    mirror.apply_retention().await;

    assert_eq!(expired(&mirror), vec![left]);
}

#[tokio::test]
async fn keeps_the_image_a_tag_left_in_a_place_the_tagged_ones_leave() {
    let _turn = crate::retention::ONE_AT_A_TIME.lock().await;
    let (mirror, left, _) = followed_in_a_remote_retaining("keep-last=2").await;
    mirror.backdate(&left, 2).await;

    mirror.apply_retention().await;

    assert_eq!(expired(&mirror), Vec::<String>::new());
}

/// The outcomes `refreshes` counted, each with how many times.
fn counted(refreshes: &TagRefreshes) -> Vec<(&'static str, f64)> {
    let samples = refreshes.samples().into_iter();
    samples
        .filter(|sample| sample.value > 0.0)
        .flat_map(|sample| {
            let outcome = sample.labels.into_iter();
            outcome
                .filter(|(label, _)| *label == Label::Outcome)
                .map(move |(_, outcome)| (outcome, sample.value))
        })
        .collect()
}

/// An upstream that no longer has the tag.
struct WithoutTheTag;

impl TagUpstream for WithoutTheTag {
    async fn points_to(
        &self,
        _: &Upstream,
        _: &TagName,
    ) -> Result<Option<Digest>, TagUpstreamError> {
        Ok(None)
    }
}

/// `mirror`'s upstream moved `v1`, and the remote was asked about it past the interval.
async fn moved_upstream() -> (Registry, Served) {
    let (upstream, mirror, served, _) = mirrored().await;
    upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    (mirror, served)
}

#[tokio::test]
async fn counts_a_refresh_that_found_the_tag_where_it_was_as_unchanged() {
    let (_, mirror, _served, _) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    let refreshes = delivered_to(&mirror, HttpUpstream::new()).await;

    assert_eq!(counted(&refreshes), vec![("unchanged", 1.0)]);
}

#[tokio::test]
async fn counts_a_refresh_that_moved_the_tag_as_moved() {
    let (mirror, _served) = moved_upstream().await;

    let refreshes = delivered_judged(&mirror, VerdictState::Compliant).await;

    assert_eq!(counted(&refreshes), vec![("moved", 1.0)]);
}

#[tokio::test]
async fn counts_a_refresh_waiting_for_the_verdict_of_the_new_image_as_waiting() {
    let (mirror, _served) = moved_upstream().await;

    let refreshes = delivered_judged(&mirror, VerdictState::Pending).await;

    assert_eq!(counted(&refreshes), vec![("waiting", 1.0)]);
}

#[tokio::test]
async fn counts_a_tag_its_upstream_no_longer_has_as_gone() {
    let (_, mirror, _served, _) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    let refreshes = delivered_to(&mirror, WithoutTheTag).await;

    assert_eq!(counted(&refreshes), vec![("gone", 1.0)]);
}

#[tokio::test]
async fn counts_an_upstream_that_fails_as_failed() {
    let (_, mirror, _served, _) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    let refreshes = delivered_to(&mirror, Failing::default()).await;

    assert_eq!(counted(&refreshes), vec![("failed", 1.0)]);
}

#[tokio::test]
async fn counts_an_upstream_that_limits_requests_as_limited() {
    let (_, mirror, _served, _) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    let limiting = Limiting {
        retry_after: Duration::from_secs(60),
    };

    let refreshes = delivered_to(&mirror, limiting).await;

    assert_eq!(counted(&refreshes), vec![("limited", 1.0)]);
}

/// An upstream holding `v1`, a remote of its whole registry declared `immutable`, and the path below
/// the remote that pulled `v1` once, with a line of its own if `has_its_own_line`.
async fn below_an_immutable_remote(has_its_own_line: bool) -> (Registry, Registry, Served, String) {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let name = format!("remote/{}", uuid::Uuid::now_v7().simple());
    let path = format!("{name}/{}", upstream.name);
    let mut declarations = vec![format!("{name}={};immutable", served.registry_url())];
    if has_its_own_line {
        declarations.push(format!("{path}={}", served.repository_url(&upstream.name)));
    }
    let mirror = Registry::declaring_all(&declarations)
        .await
        .refreshing_tags_after(Some(INTERVAL));
    mirror.manifest_below(&upstream.name, "v1").await;
    aged_in(&mirror, &path).await;
    (upstream, mirror, served, path)
}

#[tokio::test]
async fn asks_nothing_for_a_tag_below_a_remote_of_a_whole_registry_declared_immutable() {
    let (upstream, mirror, _, path) = below_an_immutable_remote(false).await;

    mirror.manifest_below(&upstream.name, "v1").await;

    assert_eq!(refreshes_asked_in(&mirror, &path).await, 0);
}

#[tokio::test]
async fn a_worker_asks_the_upstream_nothing_and_counts_nothing_for_a_tag_below_a_remote_made_immutable()
 {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let name = format!("remote/{}", uuid::Uuid::now_v7().simple());
    let path = format!("{name}/{}", upstream.name);
    let mirror = Registry::declaring_all(&[format!("{name}={}", served.registry_url())])
        .await
        .refreshing_tags_after(Some(INTERVAL));
    mirror.manifest_below(&upstream.name, "v1").await;
    aged_in(&mirror, &path).await;
    mirror.manifest_below(&upstream.name, "v1").await;
    mirror
        .redeclared(&[format!("{name}={};immutable", served.registry_url())])
        .await;
    let asked_upstream = served.requests();

    let refreshes = delivered_judging_in(
        &mirror,
        &path,
        HttpUpstream::new(),
        Some(INTERVAL),
        VerdictState::Pending,
    )
    .await;

    assert_eq!(served.requests(), asked_upstream);
    assert_eq!(counted(&refreshes), Vec::new());
}

#[tokio::test]
async fn asks_for_a_tag_below_an_immutable_remote_on_a_path_with_a_line_of_its_own() {
    let (upstream, mirror, _, path) = below_an_immutable_remote(true).await;

    mirror.manifest_below(&upstream.name, "v1").await;

    assert_eq!(refreshes_asked_in(&mirror, &path).await, 1);
}

#[tokio::test]
async fn asks_for_a_tag_below_a_remote_once_immutable_is_taken_off_its_line() {
    let (upstream, mirror, served, path) = below_an_immutable_remote(false).await;
    let remote = path.trim_end_matches(&format!("/{}", upstream.name));
    mirror
        .redeclared(&[format!("{remote}={}", served.registry_url())])
        .await;

    mirror.manifest_below(&upstream.name, "v1").await;

    assert_eq!(refreshes_asked_in(&mirror, &path).await, 1);
}
