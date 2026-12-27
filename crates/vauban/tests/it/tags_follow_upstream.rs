//! A pull of a remote's tag gets what its upstream names now, judged as on a first pull.

use serde_json::json;
use uuid::Uuid;

use crate::exempted_repositories::of_the_whole_upstream;
use crate::own_sigstore::OwnSigstore;
use crate::signed_upstream::{
    IMAGE, INDEX, LAYER, MIRROR, Mirroring, Upstream, digest_of, no_file,
};

/// An image of its own for `architecture`, and its manifest.
fn image_for(upstream: &mut Upstream, architecture: &str) -> Vec<u8> {
    let config = json!({
        "architecture": architecture, "os": "linux", "author": Uuid::now_v7(),
        "rootfs": { "type": "layers", "diff_ids": [] },
    });
    let config = config.to_string().into_bytes();
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": upstream.blob("application/vnd.oci.image.config.v1+json", &config),
        "layers": [upstream.blob(LAYER, &no_file())],
    });
    let manifest = manifest.to_string().into_bytes();
    upstream.manifest(&digest_of(&manifest), IMAGE, &manifest);
    manifest
}

/// Tags `1.0` an index of a new image for amd64 and one for arm64; answers the index and its amd64
/// image.
fn tagged_a_new_index(upstream: &mut Upstream) -> (Vec<u8>, Vec<u8>) {
    let amd64 = image_for(upstream, "amd64");
    let arm64 = image_for(upstream, "arm64");
    let listed = |image: &[u8], architecture: &str| {
        json!({
            "mediaType": IMAGE, "digest": digest_of(image), "size": image.len(),
            "platform": { "architecture": architecture, "os": "linux" },
        })
    };
    let index = json!({
        "schemaVersion": 2, "mediaType": INDEX,
        "manifests": [listed(&amd64, "amd64"), listed(&arm64, "arm64")],
    });
    let index = index.to_string().into_bytes();
    upstream.manifest("1.0", INDEX, &index);
    (index, amd64)
}

/// What the remote knows of where its tags point upstream, an hour old.
async fn an_hour_goes_by(mirroring: &Mirroring) {
    an_hour_goes_by_in(mirroring, MIRROR).await;
}

/// What `repository` knows of where its tags point upstream, an hour old.
async fn an_hour_goes_by_in(mirroring: &Mirroring, repository: &str) {
    let pool = mirroring.registry.database.pool().await;
    for aging in [
        "UPDATE tag SET updated_at = updated_at - interval '1 hour'
          WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
        "UPDATE upstream_tag SET checked_at = checked_at - interval '1 hour'
          WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
    ] {
        sqlx::query(aging)
            .bind(repository)
            .execute(&pool)
            .await
            .expect("an hour goes by");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pull_gets_the_index_its_upstream_names_now_and_the_image_it_lists_is_judged() {
    let sigstore = OwnSigstore::new();
    let (upstream, image, _) = Upstream::holding_an_index();
    let mirroring = Mirroring::of(upstream, &sigstore).await;
    mirroring.pulled("1.0");
    mirroring.pulled(&digest_of(&image));
    let (index, amd64) = tagged_a_new_index(
        &mut mirroring
            .upstream
            .lock()
            .expect("no spec panics holding it"),
    );
    an_hour_goes_by(&mirroring).await;

    let (_, tagged) = mirroring.pulled("1.0");
    mirroring.pulled(&digest_of(&amd64));

    assert_eq!(tagged.as_bytes(), index);
    assert!(is_judged(&mirroring, &digest_of(&amd64)).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pull_of_a_tag_moved_onto_an_image_policy_refuses_is_refused() {
    let sigstore = OwnSigstore::new();
    let (mut upstream, image) = Upstream::holding_an_image();
    upstream.sign_by_a_referrer(&sigstore, &image);
    let mirroring = Mirroring::of(upstream, &sigstore).await;
    let (before, _) = mirroring.pulled("1.0");
    {
        let mut upstream = mirroring
            .upstream
            .lock()
            .expect("no spec panics holding it");
        let unsigned = image_for(&mut upstream, "amd64");
        upstream.manifest("1.0", IMAGE, &unsigned);
    }
    an_hour_goes_by(&mirroring).await;

    let (now, _) = mirroring.pulled("1.0");
    let (by_digest, _) = mirroring.pulled(&digest_of(&image));

    assert_eq!([before, now, by_digest], [200, 403, 200]);
}

/// Whether a verdict is kept for `digest` in the remote.
async fn is_judged(mirroring: &Mirroring, digest: &str) -> bool {
    let pool = mirroring.registry.database.pool().await;
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM verdict WHERE repository = $1 AND artefact_digest = $2)",
    )
    .bind(MIRROR)
    .bind(digest)
    .fetch_one(&pool)
    .await
    .expect("the verdicts are readable")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tag_below_an_immutable_remote_of_a_whole_registry_stays_where_its_upstream_moved_it_from()
 {
    let sigstore = OwnSigstore::new();
    let (mut upstream, image) = Upstream::holding_an_image();
    upstream.sign_by_a_referrer(&sigstore, &image);
    let mirroring = Mirroring::of(upstream, &sigstore).await;
    of_the_whole_upstream(&mirroring).await;
    let pool = mirroring.registry.database.pool().await;
    sqlx::query("UPDATE repository SET is_immutable = true WHERE name = $1")
        .bind(MIRROR)
        .execute(&pool)
        .await
        .expect("the remote is immutable");
    let below = format!("{MIRROR}/app");
    let pulled = || {
        let path = format!("/v2/{below}/manifests/1.0");
        mirroring.registry.asks("GET", &path, IMAGE, b"").body
    };
    pulled();
    {
        let mut upstream = mirroring
            .upstream
            .lock()
            .expect("no spec panics holding it");
        let moved = image_for(&mut upstream, "amd64");
        upstream.manifest("1.0", IMAGE, &moved);
    }

    for _ in 0..3 {
        an_hour_goes_by_in(&mirroring, &below).await;
        pulled();
        mirroring.registry.database.all_delivered().await;
    }

    assert_eq!(pulled().as_bytes(), image);
}
