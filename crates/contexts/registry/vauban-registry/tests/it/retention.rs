//! Retention: `vauban maintain` expires what no rule keeps, and accounts for each one.

use std::time::Duration;

use time::OffsetDateTime;
use vauban_policy_contract::PromotionDecision;
use vauban_registry::application::Expiring;
use vauban_registry::application::port::Manifests;
use vauban_registry::domain::{HeldManifest, expired};

use crate::oci;

use axum::http::StatusCode;
use oci::{Accounted, Registry, image_index};
use tokio::sync::Mutex;

const GRACE: Duration = Duration::from_secs(24 * 60 * 60);

/// Retention runs over every repository, so these tests take turns rather than expire each
/// other's manifests.
pub static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

async fn retaining(rules: &str) -> Registry {
    let name = format!("retained/{}", uuid::Uuid::now_v7().simple());
    Registry::declaring_all(&[format!("{name};{rules}")]).await
}

/// What the trail heard about this registry's own repository.
fn expired_here(registry: &Registry) -> Vec<String> {
    expired_in(registry, &registry.name)
}

/// What the trail heard about the repository named.
fn expired_in(registry: &Registry, name: &str) -> Vec<String> {
    registry
        .accounted()
        .into_iter()
        .filter_map(|accounted| match accounted {
            Accounted::ManifestExpired { repository, digest } if repository == name => Some(digest),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn expires_all_but_the_most_recently_pushed_manifests_it_keeps() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (_, oldest) = registry.pushed_manifest("1").await;
    let (_, older) = registry.pushed_manifest("2").await;
    let (_, newest) = registry.pushed_manifest("3").await;
    registry.apply_retention().await;
    assert_eq!(
        registry.manifest(&oldest).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        registry.manifest(&older).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(registry.manifest(&newest).await.status, StatusCode::OK);
}

#[tokio::test]
async fn expires_what_was_pushed_before_the_days_it_keeps() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-days=30").await;
    let (_, stale) = registry.pushed_manifest("old").await;
    registry.backdate(&stale, 40).await;
    let (_, fresh) = registry.pushed_manifest("new").await;
    registry.apply_retention().await;
    assert_eq!(
        registry.manifest(&stale).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(registry.manifest(&fresh).await.status, StatusCode::OK);
}

#[tokio::test]
async fn accounts_for_every_manifest_it_expires() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (_, first) = registry.pushed_manifest("1").await;
    registry.pushed_manifest("2").await;
    registry.apply_retention().await;
    assert_eq!(expired_here(&registry), [first]);
}

#[tokio::test]
async fn leaves_a_repository_without_retention_untouched() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("1").await;
    registry.backdate(&digest, 4000).await;
    registry.apply_retention().await;
    assert_eq!(registry.manifest(&digest).await.status, StatusCode::OK);
}

#[tokio::test]
async fn expires_nothing_from_a_retired_repository() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    registry.pushed_manifest("1").await;
    registry.pushed_manifest("2").await;
    registry.retire().await;

    registry.apply_retention().await;

    assert_eq!(expired_here(&registry), Vec::<String>::new());
}

/// A registry of two images, and a remote of all it holds, declared with `rules`.
struct Mirrored {
    origin: Registry,
    served: oci::Served,
    mirror: Registry,
    images: [String; 2],
}

impl Mirrored {
    async fn ruled(rules: &str) -> Self {
        let unique = uuid::Uuid::now_v7().simple();
        let images = ["app", "base"].map(|image| format!("origin/{unique}/{image}"));
        let origin = Registry::declaring_all(&images).await;
        let served = origin.serve().await;
        let declaration = format!("mirror/{unique}={};{rules}", served.registry_url());
        let mirror = Registry::declaring_all(&[declaration]).await;
        Self {
            origin,
            served,
            mirror,
            images,
        }
    }

    /// Pushes an image to the registry and pulls it through the remote; answers its digest.
    async fn fetched(&self, image: &str, tag: &str) -> String {
        let (_, digest) = self.origin.pushed_manifest_into(image, tag).await;
        let response = self.mirror.manifest_below(image, tag).await;
        assert_eq!(response.status, StatusCode::OK);
        digest
    }

    /// The repository `image` is held in, below the remote.
    fn below(&self, image: &str) -> String {
        format!("{}/{image}", self.mirror.name)
    }

    fn expired(&self, image: &str) -> Vec<String> {
        expired_in(&self.mirror, &self.below(image))
    }
}

#[tokio::test]
async fn keeps_the_images_fetched_last_of_each_path_below_a_remote() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let mirrored = Mirrored::ruled("keep-last=1").await;
    let [app, base] = &mirrored.images;
    let first = mirrored.fetched(app, "1").await;
    mirrored.fetched(app, "2").await;
    mirrored.fetched(base, "1").await;

    mirrored.mirror.apply_retention().await;

    assert_eq!(
        (mirrored.expired(app), mirrored.expired(base)),
        (vec![first], vec![])
    );
}

#[tokio::test]
async fn expires_below_a_remote_what_was_fetched_before_the_days_it_keeps() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let mirrored = Mirrored::ruled("keep-days=30").await;
    let [app, _] = &mirrored.images;
    let stale = mirrored.fetched(app, "old").await;
    let below = mirrored.below(app);
    mirrored.mirror.backdate_in(&below, &stale, 40).await;
    mirrored.fetched(app, "new").await;

    mirrored.mirror.apply_retention().await;

    assert_eq!(mirrored.expired(app), [stale]);
}

#[tokio::test]
async fn fetches_again_an_image_expired_below_a_remote_once_it_is_asked_for() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let mirrored = Mirrored::ruled("keep-last=1").await;
    let [app, _] = &mirrored.images;
    let first = mirrored.fetched(app, "1").await;
    mirrored.fetched(app, "2").await;
    mirrored.mirror.apply_retention().await;

    let response = mirrored.mirror.manifest_below(app, "1").await;

    assert_eq!(
        (mirrored.expired(app), response.status),
        (vec![first], StatusCode::OK)
    );
}

#[tokio::test]
async fn an_image_below_a_remote_declared_with_retention_of_its_own_is_kept_by_that() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let mirrored = Mirrored::ruled("keep-last=1").await;
    let [app, _] = &mirrored.images;
    let first = mirrored.fetched(app, "1").await;
    mirrored.fetched(app, "2").await;
    mirrored.fetched(app, "3").await;
    let upstream = mirrored.served.repository_url(app);
    let declaration = format!("{}={upstream};keep-last=2", mirrored.below(app));
    Registry::declaring_all(&[declaration]).await;

    mirrored.mirror.apply_retention().await;

    assert_eq!(mirrored.expired(app), [first]);
}

#[tokio::test]
async fn an_image_below_a_remote_declared_with_no_retention_expires_by_none() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let mirrored = Mirrored::ruled("keep-last=1").await;
    let [app, _] = &mirrored.images;
    mirrored.fetched(app, "1").await;
    mirrored.fetched(app, "2").await;
    let upstream = mirrored.served.repository_url(app);
    Registry::declaring_all(&[format!("{}={upstream}", mirrored.below(app))]).await;

    mirrored.mirror.apply_retention().await;

    assert_eq!(mirrored.expired(app), Vec::<String>::new());
}

#[tokio::test]
async fn keeps_whole_where_it_was_promoted_an_image_expired_below_a_remote() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let mut mirrored = Mirrored::ruled("keep-last=1").await;
    let gate = oci::AskedGate::deciding(PromotionDecision::Promote);
    mirrored.mirror = mirrored.mirror.promoting(gate);
    let [app, _] = &mirrored.images;
    let first = mirrored.fetched(app, "1").await;
    let target = Registry::start().await.name;
    let promoted = mirrored
        .mirror
        .promote_from(&mirrored.below(app), &target, &first, "1")
        .await;
    mirrored.fetched(app, "2").await;

    mirrored.mirror.apply_retention().await;

    let served = mirrored.mirror.manifest_in(&target, "1").await;
    let config = served.json()["config"]["digest"].clone();
    let config = config.as_str().expect("an image has a config");
    assert_eq!(
        (promoted.status, mirrored.expired(app), served.status),
        (StatusCode::CREATED, vec![first], StatusCode::OK)
    );
    assert!(!mirrored.mirror.is_unreferenced(config).await);
}

#[tokio::test]
async fn expires_nothing_below_a_retired_remote() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let mirrored = Mirrored::ruled("keep-last=1").await;
    let [app, _] = &mirrored.images;
    mirrored.fetched(app, "1").await;
    mirrored.fetched(app, "2").await;
    mirrored.mirror.retire().await;

    mirrored.mirror.apply_retention().await;

    assert_eq!(mirrored.expired(app), Vec::<String>::new());
}

async fn is_held(registry: &Registry, digest: &str) -> bool {
    registry.manifest(digest).await.status == StatusCode::OK
}

/// An image pushed under `tag` with a referrer attached to it, as Vauban attaches its SBOM;
/// answers the image's digest and the referrer's.
async fn image_with_a_referrer(registry: &Registry, tag: &str) -> (String, String) {
    let (image, digest) = registry.pushed_manifest(tag).await;
    let (_, referrer) = registry
        .pushed_referrer(&image, &digest, "application/spdx+json")
        .await;
    (digest, referrer)
}

#[tokio::test]
async fn counts_an_image_and_what_is_attached_to_it_as_one() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=2").await;
    let oldest = image_with_a_referrer(&registry, "1").await;
    let older = image_with_a_referrer(&registry, "2").await;
    let newest = image_with_a_referrer(&registry, "3").await;

    registry.apply_retention().await;

    let held = [
        &oldest.0, &oldest.1, &older.0, &older.1, &newest.0, &newest.1,
    ];
    let mut answers = Vec::new();
    for digest in held {
        answers.push(is_held(&registry, digest).await);
    }
    assert_eq!(answers, [false, false, true, true, true, true]);
}

#[tokio::test]
async fn counts_an_index_and_its_platforms_as_one_image_and_expires_them_together() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (amd64, amd64_digest) = registry.pushed_manifest("amd64").await;
    let (arm64, arm64_digest) = registry.pushed_manifest("arm64").await;
    let index = image_index(&[(&amd64, &amd64_digest), (&arm64, &arm64_digest)]);
    registry.pushed_index("multi", &index).await;
    let index_digest = oci::blob_digest(&index);
    let (_, newest) = registry.pushed_manifest("newest").await;

    registry.apply_retention().await;

    let mut answers = Vec::new();
    for digest in [&index_digest, &amd64_digest, &arm64_digest, &newest] {
        answers.push(is_held(&registry, digest).await);
    }
    assert_eq!(answers, [false, false, false, true]);
}

#[tokio::test]
async fn keeps_an_index_of_indexes_whole_while_it_is_kept() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (platform, platform_digest) = registry.pushed_manifest("platform").await;
    let inner = image_index(&[(&platform, &platform_digest)]);
    registry.pushed_index("inner", &inner).await;
    let inner_digest = oci::blob_digest(&inner);
    let outer = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "digest": inner_digest,
            "size": inner.len(),
        }],
    }))
    .expect("an index serialises");
    registry.pushed_index("outer", &outer).await;

    registry.apply_retention().await;

    let mut answers = Vec::new();
    for digest in [&oci::blob_digest(&outer), &inner_digest, &platform_digest] {
        answers.push(is_held(&registry, digest).await);
    }
    assert_eq!(answers, [true, true, true]);
}

#[tokio::test]
async fn expires_a_signature_tagged_after_its_image_with_that_image() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (_, old) = registry.pushed_manifest("old").await;
    let (_, old_signature) = registry
        .pushed_manifest(&format!("{}.sig", old.replace(':', "-")))
        .await;
    let (_, new) = registry.pushed_manifest("new").await;
    let (_, new_signature) = registry
        .pushed_manifest(&format!("{}.sig", new.replace(':', "-")))
        .await;

    registry.apply_retention().await;

    let mut answers = Vec::new();
    for digest in [&old, &old_signature, &new, &new_signature] {
        answers.push(is_held(&registry, digest).await);
    }
    assert_eq!(answers, [false, false, true, true]);
}

#[tokio::test]
async fn keeps_the_last_image_while_the_platforms_of_one_being_pushed_wait_for_their_index() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=2").await;
    let (_, image) = registry.pushed_manifest("1").await;
    let (_, amd64) = registry.pushed_untagged_manifest().await;
    let (_, arm64) = registry.pushed_untagged_manifest().await;

    registry.apply_retention().await;

    let mut answers = Vec::new();
    for digest in [&image, &amd64, &arm64] {
        answers.push(is_held(&registry, digest).await);
    }
    assert_eq!(answers, [true, true, true]);
}

#[tokio::test]
async fn keeps_a_tagged_image_over_the_platform_of_a_push_that_never_finished() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (_, image) = registry.pushed_manifest("1").await;
    registry.backdate(&image, 3).await;
    let (_, abandoned) = registry.pushed_untagged_manifest().await;
    registry.backdate(&abandoned, 2).await;

    registry.apply_retention().await;

    assert!(!is_held(&registry, &abandoned).await);
    assert!(is_held(&registry, &image).await);
}

/// What `registry` holds as retention reads it now, and when it read.
async fn read_for_expiry(registry: &Registry) -> (OffsetDateTime, Vec<HeldManifest>) {
    let read_at = OffsetDateTime::now_utc();
    let held = registry
        .manifests()
        .held(&registry.repository())
        .await
        .expect("what the repository holds is read");
    (read_at, held)
}

/// Expires what `rules` no longer keep of `held`, read at `read_at`, as retention does.
async fn expired_since(
    registry: &Registry,
    rules: &str,
    (read_at, held): (OffsetDateTime, Vec<HeldManifest>),
) {
    let rules = rules.parse().expect("retention rules");
    let (manifests, repository) = (registry.manifests(), registry.repository());
    let mut expiring = Expiring::read_at(read_at);
    for manifest in expired(GRACE, rules, &held) {
        expiring
            .expire(&manifests, &repository, manifest)
            .await
            .expect("the manifest is expired or kept");
    }
}

#[tokio::test]
async fn keeps_a_platform_an_index_pushed_while_retention_runs_lists() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (amd64, amd64_digest) = registry.pushed_manifest("amd64").await;
    let (arm64, arm64_digest) = registry.pushed_manifest("arm64").await;
    let first = image_index(&[(&amd64, &amd64_digest), (&arm64, &arm64_digest)]);
    registry.pushed_index("first", &first).await;
    for digest in [&amd64_digest, &arm64_digest, &oci::blob_digest(&first)] {
        registry.backdate(digest, 3).await;
    }
    registry.pushed_manifest("newest").await;
    let read = read_for_expiry(&registry).await;
    let (riscv, riscv_digest) = registry.pushed_manifest("riscv").await;
    let second = image_index(&[(&amd64, &amd64_digest), (&riscv, &riscv_digest)]);
    registry.pushed_index("second", &second).await;

    expired_since(&registry, "keep-last=1", read).await;

    assert!(is_held(&registry, &amd64_digest).await);
}

#[tokio::test]
async fn keeps_an_untagged_image_tagged_while_retention_runs() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (old, old_digest) = registry.pushed_untagged_manifest().await;
    registry.backdate(&old_digest, 3).await;
    registry.pushed_manifest("newest").await;
    let read = read_for_expiry(&registry).await;
    registry.pushed_again("rollback", &old).await;

    expired_since(&registry, "keep-last=1", read).await;

    assert!(is_held(&registry, &old_digest).await);
}

#[tokio::test]
async fn keeps_what_is_attached_to_an_image_tagged_while_retention_runs() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let registry = retaining("keep-last=1").await;
    let (old, old_digest) = registry.pushed_untagged_manifest().await;
    let (_, signature) = registry
        .pushed_manifest(&format!("{}.sig", old_digest.replace(':', "-")))
        .await;
    let (_, sbom) = registry
        .pushed_referrer(&old, &old_digest, "application/spdx+json")
        .await;
    let (_, sbom_signature) = registry
        .pushed_manifest(&format!("{}.sig", sbom.replace(':', "-")))
        .await;
    let all = [&old_digest, &signature, &sbom, &sbom_signature];
    for digest in all {
        registry.backdate(digest, 3).await;
    }
    registry.pushed_manifest("newest").await;
    let read = read_for_expiry(&registry).await;
    registry.pushed_again("rollback", &old).await;

    expired_since(&registry, "keep-last=1", read).await;

    let mut answers = Vec::new();
    for digest in all {
        answers.push(is_held(&registry, digest).await);
    }
    assert_eq!(answers, [true; 4]);
}
