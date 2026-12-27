//! A remote's tag follows its upstream: once the last answer is older than an interval, a pull asks
//! where the tag points before it is answered, and gets what the upstream names now.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::{Method, StatusCode};
use serde_json::json;
use vauban_policy_contract::{
    DenialReference, Enforcement, PullDecision, PulledArtefact, Refusal, RefusalKind,
};
use vauban_registry::application::TagRefreshes;
use vauban_registry::application::port::{Manifests, TagUpstream, TagUpstreamError};
use vauban_registry::domain::{TagName, Upstream};
use vauban_registry::infrastructure::upstream::HttpUpstream;
use vauban_storage::contract::Digest;
use vauban_telemetry::Label;

use crate::logged::Logged;
use crate::oci::{self, Accounted, Registry, Served};

const INTERVAL: Duration = Duration::from_secs(600);

/// How long a pull waits for the upstream to say where a tag points, and more.
const PAST_THE_LONGEST_ANSWER: Duration = Duration::from_secs(7);

/// An upstream holding `v1`, and a remote of it that pulled `v1` once; the digest it holds.
async fn mirrored() -> (Registry, Registry, Served, String) {
    let upstream = Registry::start().await;
    let (_, held) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = mirroring(&upstream, &served).await;
    (upstream, mirror, served, held)
}

/// A remote of `upstream` that pulled `v1` once.
async fn mirroring(upstream: &Registry, served: &Served) -> Registry {
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name))
        .await
        .following_tags_after(INTERVAL);
    mirror.manifest("v1").await;
    mirror
}

/// The same as [`mirrored`], its upstream having moved `v1` an hour ago; the digests before and now.
async fn moved_upstream() -> (Registry, Registry, Served, String, String) {
    let (upstream, mirror, served, held) = mirrored().await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    (upstream, mirror, served, held, moved)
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
    asked: Arc<AtomicUsize>,
}

impl TagUpstream for Failing {
    async fn points_to(
        &self,
        _: &Upstream,
        _: &TagName,
    ) -> Result<Option<Digest>, TagUpstreamError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Err(TagUpstreamError::Failed("the upstream is down".into()))
    }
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

/// An upstream that never answers.
struct Silent;

impl TagUpstream for Silent {
    async fn points_to(
        &self,
        _: &Upstream,
        _: &TagName,
    ) -> Result<Option<Digest>, TagUpstreamError> {
        std::future::pending().await
    }
}

/// An upstream naming an image it does not give.
struct NamingWhatItLacks;

impl TagUpstream for NamingWhatItLacks {
    async fn points_to(
        &self,
        _: &Upstream,
        _: &TagName,
    ) -> Result<Option<Digest>, TagUpstreamError> {
        let lacked = oci::blob_digest(b"an image the upstream lacks");
        Ok(Some(lacked.parse().expect("a digest")))
    }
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

#[tokio::test]
async fn answers_a_pull_past_the_interval_with_what_the_upstream_names_now() {
    let (_, mirror, _served, _, moved) = moved_upstream().await;

    let pulled = mirror.manifest("v1").await;

    assert_eq!(tagged(&pulled), Some(moved.as_str()));
}

#[tokio::test]
async fn answers_a_head_past_the_interval_with_what_the_upstream_names_now() {
    let (_, mirror, _served, _, moved) = moved_upstream().await;

    let uri = format!("/v2/{}/manifests/v1", mirror.name);
    let headed = mirror.send(Method::HEAD, &uri, &[], Vec::new()).await;

    assert_eq!(tagged(&headed), Some(moved.as_str()));
}

#[tokio::test]
async fn follows_a_tag_onto_an_image_reusing_the_layers_already_held() {
    let upstream = Registry::start().await;
    let (_, layers) = upstream.pushed_image_of(1, "v1").await;
    let served = upstream.serve().await;
    let mirror = mirroring(&upstream, &served).await;
    let (_, moved) = upstream.pushed_manifest_over(&layers[0], "v1").await;
    upstream.lost_blob(&layers[0]).await;
    aged(&mirror).await;

    let pulled = mirror.manifest("v1").await;

    assert_eq!(tagged(&pulled), Some(moved.as_str()));
}

#[tokio::test]
async fn asks_the_upstream_once_for_pulls_that_arrive_together() {
    let (_, mirror, served, _) = mirrored().await;
    aged(&mirror).await;
    let asked_upstream = served.requests();

    tokio::join!(
        mirror.manifest("v1"),
        mirror.manifest("v1"),
        mirror.manifest("v1")
    );

    assert_eq!(served.requests(), asked_upstream + 1);
}

#[tokio::test]
async fn asks_nothing_for_a_pull_by_digest() {
    let (_, mirror, served, held) = mirrored().await;
    aged(&mirror).await;
    let asked_upstream = served.requests();

    mirror.manifest(&held).await;

    assert_eq!(served.requests(), asked_upstream);
}

#[tokio::test]
async fn asks_nothing_for_a_tag_within_the_interval() {
    let (_, mirror, served, _) = mirrored().await;
    let asked_upstream = served.requests();

    mirror.manifest("v1").await;

    assert_eq!(served.requests(), asked_upstream);
}

#[tokio::test]
async fn asks_nothing_within_the_interval_of_an_answer() {
    let (_, mirror, served, _) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    let asked_upstream = served.requests();

    mirror.manifest("v1").await;

    assert_eq!(served.requests(), asked_upstream);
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
        .following_tags_after(INTERVAL);
    mirror.manifest("v1").await;
    aged(&mirror).await;
    let asked_upstream = served.requests();

    mirror.manifest("v1").await;

    assert_eq!(served.requests(), asked_upstream);
}

#[tokio::test]
async fn asks_nothing_for_a_tag_of_a_retired_remote() {
    let (_, mirror, served, _) = mirrored().await;
    aged(&mirror).await;
    mirror.retire().await;
    let asked_upstream = served.requests();

    mirror.manifest("v1").await;

    assert_eq!(served.requests(), asked_upstream);
}

#[tokio::test]
async fn serves_the_image_held_and_says_so_in_the_log_when_the_upstream_is_down() {
    let (_, mirror, served, held) = mirrored().await;
    aged(&mirror).await;
    served.stop();
    let logged = Logged::listening();

    let pulled = mirror.manifest("v1").await;

    assert_eq!(tagged(&pulled), Some(held.as_str()));
    let logged = logged.text();
    assert!(logged.contains("served from the cache"), "{logged}");
    assert!(logged.contains(&mirror.name), "{logged}");
}

#[tokio::test]
async fn serves_the_image_held_when_the_upstream_never_answers() {
    let (_, mirror, _served, held) = mirrored().await;
    let mirror = mirror.following_tags_of(Silent, INTERVAL, Arc::default());
    aged(&mirror).await;

    let pulled = tokio::time::timeout(PAST_THE_LONGEST_ANSWER, mirror.manifest("v1")).await;

    let pulled = pulled.expect("the pull does not wait for the upstream");
    assert_eq!(tagged(&pulled), Some(held.as_str()));
}

#[tokio::test]
async fn asks_a_failing_upstream_again_only_after_the_interval() {
    let (_, mirror, _served, _) = mirrored().await;
    let failing = Failing::default();
    let mirror = mirror.following_tags_of(failing.clone(), INTERVAL, Arc::default());
    aged(&mirror).await;

    mirror.manifest("v1").await;
    mirror.manifest("v1").await;
    let asked_within = failing.asked.load(Ordering::SeqCst);
    aged(&mirror).await;
    mirror.manifest("v1").await;

    assert_eq!([asked_within, failing.asked.load(Ordering::SeqCst)], [1, 2]);
}

#[tokio::test]
async fn asks_a_limiting_upstream_again_no_sooner_than_it_says() {
    let (_, mirror, served, held, _) = moved_upstream().await;
    let limiting = Limiting {
        retry_after: Duration::from_secs(2 * 3600),
    };
    let mirror = mirror.following_tags_of(limiting, INTERVAL, Arc::default());
    mirror.manifest("v1").await;
    let mirror = mirror.following_tags_after(INTERVAL);
    aged(&mirror).await;
    let asked_upstream = served.requests();

    let pulled = mirror.manifest("v1").await;

    assert_eq!(tagged(&pulled), Some(held.as_str()));
    assert_eq!(served.requests(), asked_upstream);
}

#[tokio::test]
async fn waits_for_the_new_image_however_long_it_downloads() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let (served, blobs) = upstream.serve_holding_blobs_back().await;
    let mirror = mirroring(&upstream, &served).await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    blobs.hold();

    let released = async {
        tokio::time::sleep(PAST_THE_LONGEST_ANSWER).await;
        blobs.release();
    };
    let (pulled, ()) = tokio::join!(mirror.manifest("v1"), released);

    assert_eq!(tagged(&pulled), Some(moved.as_str()));
}

#[tokio::test]
async fn another_replica_waits_too_for_the_image_one_is_downloading() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let (served, blobs) = upstream.serve_holding_blobs_back().await;
    let mirror = mirroring(&upstream, &served).await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    blobs.hold();
    let gone = tokio::time::timeout(Duration::from_secs(2), mirror.manifest("v1")).await;
    assert!(gone.is_err(), "the client left before the download ended");
    let replica = mirror.following_tags_after(INTERVAL);

    let released = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        blobs.release();
    };
    let (pulled, ()) = tokio::join!(replica.manifest("v1"), released);

    assert_eq!(tagged(&pulled), Some(moved.as_str()));
}

#[tokio::test]
async fn serves_the_image_held_and_says_so_when_the_upstream_does_not_give_the_new_one() {
    let (_, mirror, _served, held) = mirrored().await;
    let mirror = mirror.following_tags_of(NamingWhatItLacks, INTERVAL, Arc::default());
    aged(&mirror).await;
    let logged = Logged::listening();

    let pulled = mirror.manifest("v1").await;

    assert_eq!(tagged(&pulled), Some(held.as_str()));
    let logged = logged.text();
    assert!(logged.contains("did not give the image"), "{logged}");
}

#[tokio::test]
async fn learns_where_a_tag_points_from_the_manifest_when_the_upstream_names_no_digest() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve_naming_no_digest_on_head().await;
    let mirror = mirroring(&upstream, &served).await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;

    let pulled = mirror.manifest("v1").await;

    assert_eq!(tagged(&pulled), Some(moved.as_str()));
}

#[tokio::test]
async fn records_where_the_upstream_moved_a_tag() {
    let (_, mirror, _served, held, moved) = moved_upstream().await;

    mirror.manifest("v1").await;

    assert_eq!(learnt(&mirror).await, Some(moved.clone()));
    assert_eq!(mirror.divergences_eventually("v1").await, [(held, moved)]);
}

#[tokio::test]
async fn forgets_what_it_learnt_of_a_tag_once_the_image_under_it_is_deleted() {
    let (_, mirror, _served, held) = mirrored().await;
    aged(&mirror).await;
    mirror.manifest("v1").await;

    mirror.deleted_manifest(&held).await;

    assert_eq!(learnt(&mirror).await, None);
}

#[tokio::test]
async fn keeps_the_image_before_pullable_by_its_digest_once_the_tag_moved() {
    let (_, mirror, _served, held, _) = moved_upstream().await;

    mirror.manifest("v1").await;

    assert_eq!(mirror.manifest(&held).await.status, StatusCode::OK);
}

#[tokio::test]
async fn accounts_once_for_a_tag_that_followed_its_upstream() {
    let (_, mirror, _served, _, moved) = moved_upstream().await;

    mirror.manifest("v1").await;
    mirror.manifest("v1").await;

    let followed: Vec<_> = mirror
        .accounted()
        .into_iter()
        .filter(|accounted| matches!(accounted, Accounted::TagFollowedUpstream { .. }))
        .collect();
    let expected = Accounted::TagFollowedUpstream {
        repository: mirror.name.clone(),
        tag: "v1".to_owned(),
        digest: moved,
    };
    assert_eq!(followed, [expected]);
}

#[tokio::test]
async fn refuses_a_pull_of_the_tag_once_it_moved_onto_an_image_policy_refuses() {
    let (_, mirror, _served, _, moved) = moved_upstream().await;
    mirror.manifest("v1").await;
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

/// An upstream tagging an index `v1`, and a remote of it that held an index before, with its images
/// for `platforms_held`; what the upstream tags `v1` now.
async fn mirrored_index(platforms_held: &[&str]) -> (Registry, Served, Registry, Indexed) {
    let upstream = Registry::start().await;
    let before = indexed(&upstream).await;
    let served = upstream.serve().await;
    let mirror = mirroring(&upstream, &served).await;
    for architecture in platforms_held {
        mirror.manifest(before.image_for(architecture)).await;
    }
    let now = indexed(&upstream).await;
    aged(&mirror).await;
    (upstream, served, mirror, now)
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

/// What a remote holds of an index `v1` listed for `now`, once it follows its upstream there from an
/// index for `before` of which it held the first image.
async fn held_once_followed(before: &[serde_json::Value], now: &[serde_json::Value]) -> Vec<bool> {
    let upstream = Registry::start().await;
    let (_, listed_before) = index_of(&upstream, before).await;
    let served = upstream.serve().await;
    let mirror = mirroring(&upstream, &served).await;
    mirror.manifest(&listed_before[0]).await;
    let (_, listed_now) = index_of(&upstream, now).await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
    let mut held = Vec::new();
    for listed in &listed_now {
        held.push(holds(&mirror, listed).await);
    }
    held
}

#[tokio::test]
async fn follows_a_tag_onto_an_index_with_the_images_of_the_platforms_held_alone() {
    let (_, _served, mirror, now) = mirrored_index(&["amd64"]).await;

    let pulled = mirror.manifest("v1").await;

    assert_eq!(tagged(&pulled), Some(now.index.as_str()));
    assert_eq!(
        [
            holds(&mirror, &now.amd64).await,
            holds(&mirror, &now.arm64).await
        ],
        [true, false]
    );
}

#[tokio::test]
async fn follows_a_tag_onto_an_index_where_no_platform_was_held() {
    let (_, _served, mirror, now) = mirrored_index(&[]).await;

    let pulled = mirror.manifest("v1").await;

    assert_eq!(tagged(&pulled), Some(now.index.as_str()));
}

#[tokio::test]
async fn keeps_a_tag_on_an_index_while_the_image_for_a_platform_held_cannot_be_fetched() {
    let (upstream, _served, mirror, now) = mirrored_index(&["amd64"]).await;
    upstream.lost_blob(&now.amd64).await;

    let pulled = mirror.manifest("v1").await;

    assert_eq!(pulled.status, StatusCode::OK);
    assert_ne!(tagged(&pulled), Some(now.index.as_str()));
}

#[tokio::test]
async fn takes_a_platform_for_the_same_whether_or_not_its_variant_is_written() {
    let held = held_once_followed(
        &[json!({ "architecture": "arm64", "os": "linux", "variant": "v8" })],
        &[json!({ "architecture": "arm64", "os": "linux" })],
    )
    .await;

    assert_eq!(held, [true]);
}

#[tokio::test]
async fn fetches_every_image_an_index_lists_for_a_platform_held() {
    let windows = json!({ "architecture": "amd64", "os": "windows" });

    let held = held_once_followed(
        std::slice::from_ref(&windows),
        &[windows.clone(), windows.clone()],
    )
    .await;

    assert_eq!(held, [true, true]);
}

#[tokio::test]
async fn fetches_the_images_an_index_lists_without_a_platform_where_one_such_was_held() {
    let amd64 = json!({ "architecture": "amd64", "os": "linux" });

    let held = held_once_followed(
        &[serde_json::Value::Null, amd64.clone()],
        &[amd64, serde_json::Value::Null],
    )
    .await;

    assert_eq!(held, [false, true]);
}

/// An upstream that moved `v1` an hour ago, and a virtual repository over a remote of it declared
/// `member_rules`; the registry, the virtual's name, and the digests of `v1` before and now.
async fn moved_below_a_virtual(member_rules: &str) -> (Registry, Served, String, String, String) {
    let upstream = Registry::start().await;
    let (_, held) = upstream.pushed_manifest("v1").await;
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
    .following_tags_after(INTERVAL);
    registry.manifest_in(&virtual_name, "v1").await;
    let (_, moved) = upstream.pushed_manifest("v1").await;
    aged_in(&registry, &member).await;
    (registry, served, virtual_name, held, moved)
}

#[tokio::test]
async fn answers_a_pull_through_a_virtual_repository_with_what_its_member_s_tag_now_names() {
    let (registry, _served, virtual_name, _, moved) = moved_below_a_virtual("").await;

    let pulled = registry.manifest_in(&virtual_name, "v1").await;

    assert_eq!(tagged(&pulled), Some(moved.as_str()));
}

#[tokio::test]
async fn keeps_the_tags_of_a_member_declared_immutable_through_a_virtual_repository() {
    let (registry, _served, virtual_name, held, _) = moved_below_a_virtual(";immutable").await;

    let pulled = registry.manifest_in(&virtual_name, "v1").await;

    assert_eq!(tagged(&pulled), Some(held.as_str()));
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
        .following_tags_after(INTERVAL);
    mirror.manifest("v1").await;
    let (_, followed) = upstream.pushed_manifest("v1").await;
    aged(&mirror).await;
    mirror.manifest("v1").await;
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

/// How a pull past the interval counts where `upstream` says where tags point.
async fn counted_asking(upstream: impl TagUpstream + 'static) -> Vec<(&'static str, f64)> {
    let refreshes = Arc::new(TagRefreshes::default());
    let (_, mirror, _served, _) = mirrored().await;
    let mirror = mirror.following_tags_of(upstream, INTERVAL, refreshes.clone());
    aged(&mirror).await;
    mirror.manifest("v1").await;
    counted(&refreshes)
}

#[tokio::test]
async fn counts_a_refresh_that_found_the_tag_where_it_was_as_unchanged() {
    assert_eq!(
        counted_asking(HttpUpstream::new()).await,
        [("unchanged", 1.0)]
    );
}

#[tokio::test]
async fn counts_a_refresh_that_moved_the_tag_as_moved() {
    let refreshes = Arc::new(TagRefreshes::default());
    let (_, mirror, _served, ..) = moved_upstream().await;
    let mirror = mirror.following_tags_of(HttpUpstream::new(), INTERVAL, refreshes.clone());

    mirror.manifest("v1").await;

    assert_eq!(counted(&refreshes), [("moved", 1.0)]);
}

#[tokio::test]
async fn counts_a_tag_its_upstream_no_longer_has_as_gone() {
    assert_eq!(counted_asking(WithoutTheTag).await, [("gone", 1.0)]);
}

#[tokio::test]
async fn counts_an_upstream_that_fails_as_failed() {
    assert_eq!(counted_asking(Failing::default()).await, [("failed", 1.0)]);
}

#[tokio::test]
async fn counts_an_upstream_that_does_not_give_the_image_it_names_as_failed() {
    assert_eq!(counted_asking(NamingWhatItLacks).await, [("failed", 1.0)]);
}

#[tokio::test]
async fn counts_an_upstream_that_limits_requests_as_limited() {
    let limiting = Limiting {
        retry_after: Duration::from_secs(60),
    };

    assert_eq!(counted_asking(limiting).await, [("limited", 1.0)]);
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
        .following_tags_after(INTERVAL);
    mirror.manifest_below(&upstream.name, "v1").await;
    aged_in(&mirror, &path).await;
    (upstream, mirror, served, path)
}

#[tokio::test]
async fn asks_nothing_for_a_tag_below_a_remote_of_a_whole_registry_declared_immutable() {
    let (upstream, mirror, served, _) = below_an_immutable_remote(false).await;
    let asked_upstream = served.requests();

    mirror.manifest_below(&upstream.name, "v1").await;

    assert_eq!(served.requests(), asked_upstream);
}

#[tokio::test]
async fn asks_for_a_tag_below_an_immutable_remote_on_a_path_with_a_line_of_its_own() {
    let (upstream, mirror, served, _) = below_an_immutable_remote(true).await;
    let asked_upstream = served.requests();

    mirror.manifest_below(&upstream.name, "v1").await;

    assert_eq!(served.requests(), asked_upstream + 1);
}

#[tokio::test]
async fn asks_for_a_tag_below_a_remote_once_immutable_is_taken_off_its_line() {
    let (upstream, mirror, served, path) = below_an_immutable_remote(false).await;
    let remote = path.trim_end_matches(&format!("/{}", upstream.name));
    mirror
        .redeclared(&[format!("{remote}={}", served.registry_url())])
        .await;
    let asked_upstream = served.requests();

    mirror.manifest_below(&upstream.name, "v1").await;

    assert_eq!(served.requests(), asked_upstream + 1);
}
