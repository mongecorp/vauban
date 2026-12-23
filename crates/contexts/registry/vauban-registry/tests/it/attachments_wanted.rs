//! A refusal a signature could clear has the upstream of its image asked again, by a worker.

use axum::http::StatusCode;
use serde_json::json;
use time::macros::datetime;
use vauban_outbox::Handler;
use vauban_policy_contract::{
    DenialReference, PromotionDecision, PullDecision, Refusal, RefusalKind,
};
use vauban_registry::contract::{ATTACHMENTS_WANTED, ArtefactAttachments};
use vauban_registry::infrastructure::attachments_wanted_events::AttachmentsWantedHandler;

use crate::oci::{self, AskedGate, Registry, Served};
use crate::oci_enforcement::Deciding;

const SIGNATURE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

fn refusal(kind: RefusalKind) -> Refusal {
    Refusal {
        kind,
        reference: DenialReference::new("dn_0000".to_owned()),
        rule: "signed".to_owned(),
        rule_author: "alice".to_owned(),
        rule_author_name: None,
        rule_modified_at: datetime!(2026-12-01 09:00 UTC),
        advisory: None,
        component: None,
        path: None,
        explanation: None,
    }
}

/// An upstream's image, held by a remote repository.
struct Mirrored {
    upstream: Registry,
    served: Served,
    mirror: Registry,
    image: Vec<u8>,
    digest: String,
}

impl Mirrored {
    async fn start() -> Self {
        let upstream = Registry::start().await;
        let (image, digest) = upstream.pushed_manifest("v1").await;
        let served = upstream.serve().await;
        let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
        assert_eq!(mirror.manifest("v1").await.status, StatusCode::OK);
        Self {
            upstream,
            served,
            mirror,
            image,
            digest,
        }
    }

    async fn refusing(self, refusal: Refusal) -> Self {
        let refusing = Deciding::always(PullDecision::Refuse(refusal));
        Self {
            mirror: self.mirror.enforced_by(refusing).await,
            ..self
        }
    }

    async fn signed_upstream(&self) -> String {
        let signed = self
            .upstream
            .pushed_referrer(&self.image, &self.digest, SIGNATURE);
        signed.await.1
    }

    async fn delivered(&self) {
        delivered(&self.mirror, &self.digest).await;
    }

    async fn referrers(&self) -> serde_json::Value {
        let listed = self.mirror.referrers(&self.digest, "").await.json();
        listed["manifests"].clone()
    }

    async fn is_still_to_ask(&self) -> bool {
        let mirror = self.mirror.kept(&self.mirror.name).await.expect("a remote");
        let digest = self.digest.parse().expect("a digest");
        let placements = self.mirror.placements();
        let asked = placements.are_to_ask(&digest, mirror.authority().as_uuid());
        asked.await.expect("the placements answer")
    }
}

/// Has `mirror` handle the ask about `digest`, as `work` does once it is delivered.
async fn delivered(mirror: &Registry, digest: &str) {
    let wanted = json!({ "repository": mirror.name, "digest": digest });
    AttachmentsWantedHandler(mirror.remote_fetches())
        .handle(&wanted)
        .await
        .expect("the ask is handled");
}

/// The digests of `repository` whose upstream is to be asked again, in the order they were wanted.
async fn wanted(registry: &Registry, repository: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT payload->>'digest' FROM outbox
          WHERE topic = $1 AND payload->>'repository' = $2 ORDER BY id",
    )
    .bind(ATTACHMENTS_WANTED)
    .bind(repository)
    .fetch_all(&registry.pool())
    .await
    .expect("the outbox is readable")
}

#[tokio::test]
async fn a_pull_refused_for_want_of_a_signature_has_the_upstream_asked_again() {
    let mirrored = Mirrored::start()
        .await
        .refusing(refusal(RefusalKind::Unattested))
        .await;

    let pulled = mirrored.mirror.manifest("v1").await;

    assert_eq!(pulled.status, StatusCode::FORBIDDEN);
    let asked = wanted(&mirrored.mirror, &mirrored.mirror.name).await;
    assert_eq!(asked, [mirrored.digest]);
}

#[tokio::test]
async fn a_pull_refused_for_want_of_a_signature_has_the_upstream_asked_again_of_the_index_listing_it()
 {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let index = json!({
        "schemaVersion": 2,
        "mediaType": oci::OCI_INDEX,
        "manifests": [{ "mediaType": oci::OCI_MANIFEST, "digest": digest, "size": image.len() }],
    })
    .to_string();
    upstream.pushed_index("multi", index.as_bytes()).await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    let fetched = mirror.manifest("multi").await;
    assert_eq!(fetched.status, StatusCode::OK);
    let listing = fetched
        .header("docker-content-digest")
        .expect("the index's digest is answered")
        .to_owned();
    let refusing = Deciding::always(PullDecision::Refuse(refusal(RefusalKind::Unattested)));
    let mirror = mirror.enforced_by(refusing).await;

    let pulled = mirror.manifest(&digest).await;

    assert_eq!(pulled.status, StatusCode::FORBIDDEN);
    assert_eq!(wanted(&mirror, &mirror.name).await, [digest, listing]);
}

#[tokio::test]
async fn a_pull_refused_through_a_virtual_repository_has_its_remote_member_s_upstream_asked() {
    let upstream = Registry::start().await;
    let (_, digest) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let id = uuid::Uuid::now_v7().simple();
    let (group, remote) = (format!("all/{id}"), format!("mirror/{id}"));
    let declared = [
        format!("{group}=[{remote}]"),
        format!("{remote}={}", served.repository_url(&upstream.name)),
    ];
    let refusing = Deciding::always(PullDecision::Refuse(refusal(RefusalKind::Unattested)));
    let registry = Registry::declaring_all(&declared).await;
    let registry = registry.enforced_in(&group, refusing).await;

    let pulled = registry.manifest_in(&group, "v1").await;

    assert_eq!(pulled.status, StatusCode::FORBIDDEN);
    assert_eq!(wanted(&registry, &remote).await, [digest]);
}

#[tokio::test]
async fn a_pull_refused_for_another_rule_asks_its_upstream_nothing() {
    let mirrored = Mirrored::start()
        .await
        .refusing(refusal(RefusalKind::NonCompliant))
        .await;

    mirrored.mirror.manifest("v1").await;

    let asked = wanted(&mirrored.mirror, &mirrored.mirror.name).await;
    assert!(asked.is_empty());
}

#[tokio::test]
async fn an_upstream_is_asked_again_once_in_ten_minutes_however_many_pulls_are_refused() {
    let mirrored = Mirrored::start()
        .await
        .refusing(refusal(RefusalKind::Unattested))
        .await;
    let mirror = &mirrored.mirror;
    for _ in 0..3 {
        mirror.manifest("v1").await;
    }
    let asked_at_first = wanted(mirror, &mirror.name).await.len();
    for (minutes, asked) in [(9, 1), (2, 2)] {
        mirror.asked_earlier(&mirrored.digest, minutes).await;
        mirror.manifest("v1").await;
        assert_eq!(wanted(mirror, &mirror.name).await.len(), asked);
    }
    assert_eq!(asked_at_first, 1);
}

#[tokio::test]
async fn an_image_pushed_to_a_local_repository_has_no_upstream_to_ask() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let refusing = Deciding::always(PullDecision::Refuse(refusal(RefusalKind::Unattested)));
    let registry = registry.enforced_by(refusing).await;

    registry.manifest("v1").await;

    assert!(wanted(&registry, &registry.name).await.is_empty());
}

#[tokio::test]
async fn a_promotion_refused_for_want_of_a_signature_has_its_source_s_upstream_asked_again() {
    let upstream = Registry::start().await;
    let (_, digest) = upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let id = uuid::Uuid::now_v7().simple();
    let (source, target) = (format!("mirror/{id}"), format!("releases/{id}"));
    let remote = format!("{source}={}", served.repository_url(&upstream.name));
    let gate = AskedGate::deciding(PromotionDecision::Refuse(refusal(RefusalKind::Unattested)));
    let mirror = Registry::declaring_all(&[remote, target.clone()])
        .await
        .promoting(gate);
    mirror.manifest("v1").await;

    mirror.promote(&target, &digest, "1.0", None).await;

    assert_eq!(wanted(&mirror, &source).await, [digest]);
}

#[tokio::test]
async fn a_promotion_refused_for_an_image_an_index_lists_has_its_upstream_asked_about_that_image_and_the_index()
 {
    let upstream = Registry::start().await;
    let (platform, platform_digest) = upstream.pushed_manifest("amd64").await;
    let index = oci::image_index(&[(&platform, &platform_digest)]);
    upstream.pushed_index("v1", &index).await;
    let served = upstream.serve().await;
    let id = uuid::Uuid::now_v7().simple();
    let (source, target) = (format!("mirror/{id}"), format!("releases/{id}"));
    let remote = format!("{source}={}", served.repository_url(&upstream.name));
    let gate = AskedGate::deciding(PromotionDecision::Refuse(refusal(RefusalKind::Unattested)));
    let mirror = Registry::declaring_all(&[remote, target.clone()])
        .await
        .promoting(gate);
    mirror.manifest("v1").await;
    mirror.manifest(&platform_digest).await;

    let digest = oci::blob_digest(&index);
    mirror.promote(&target, &digest, "1.0", None).await;

    assert_eq!(wanted(&mirror, &source).await, [platform_digest, digest]);
}

#[tokio::test]
async fn holds_the_signature_its_upstream_has_had_since_the_image_was_fetched() {
    let mirrored = Mirrored::start().await;
    let signature = mirrored.signed_upstream().await;

    mirrored.delivered().await;

    assert_eq!(mirrored.referrers().await[0]["digest"], signature);
}

#[tokio::test]
async fn takes_in_once_what_is_delivered_twice() {
    let mirrored = Mirrored::start().await;
    let signature = mirrored.signed_upstream().await;
    mirrored.delivered().await;
    let taken_in = mirrored.mirror.ingested(&signature).await.len();

    mirrored.delivered().await;

    assert_eq!(mirrored.mirror.ingested(&signature).await.len(), taken_in);
}

#[tokio::test]
async fn an_upstream_that_is_down_changes_nothing_of_what_is_held() {
    let mirrored = Mirrored::start().await;
    let signature = mirrored.signed_upstream().await;
    mirrored.delivered().await;
    let Mirrored {
        served,
        mirror,
        digest,
        ..
    } = mirrored;
    served.stop();

    delivered(&mirror, &digest).await;

    let referrers = mirror.referrers(&digest, "").await.json();
    assert_eq!(referrers["manifests"][0]["digest"], signature);
}

#[tokio::test]
async fn an_upstream_that_answers_when_asked_again_has_nothing_left_to_be_asked() {
    let upstream = Registry::start().await;
    let (image, digest) = upstream.pushed_manifest("v1").await;
    let failing = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let is_failing = failing.clone();
    let refused = move |path: &str| {
        is_failing.load(std::sync::atomic::Ordering::SeqCst) && path.contains("/referrers/")
    };
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    let served = upstream.serve_refusing(status, refused).await;
    let mirror = Registry::mirroring(&served.repository_url(&upstream.name)).await;
    mirror.manifest("v1").await;
    let mirrored = Mirrored {
        upstream,
        served,
        mirror,
        image,
        digest,
    };
    mirrored.delivered().await;
    assert!(mirrored.is_still_to_ask().await);

    failing.store(false, std::sync::atomic::Ordering::SeqCst);
    mirrored.delivered().await;

    assert!(!mirrored.is_still_to_ask().await);
}

#[tokio::test]
async fn an_image_deleted_since_has_its_upstream_asked_nothing() {
    let mirrored = Mirrored::start().await;
    mirrored.signed_upstream().await;
    mirrored.mirror.deleted_manifest(&mirrored.digest).await;

    mirrored.delivered().await;

    assert_eq!(mirrored.referrers().await, json!([]));
}
