//! A remote's tag on a multi-platform index follows its upstream once policy has judged the image
//! the new index lists for each platform the remote held.

use std::time::{Duration, Instant};

use serde_json::json;
use uuid::Uuid;
use vauban_composition::infrastructure::COMPOSITION;
use vauban_registry::contract::ARTEFACT_INGESTED;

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
        "UPDATE upstream_tag SET checked_at = checked_at - interval '1 hour',
                refresh_asked_at = refresh_asked_at - interval '1 hour'
          WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
    ] {
        sqlx::query(aging)
            .bind(repository)
            .execute(&pool)
            .await
            .expect("an hour goes by");
    }
}

/// What a pull of `1.0` answers once it is `index`, or 60 s went by, an hour going by between
/// pulls.
async fn tagged_at_last(mirroring: &Mirroring, index: &str) -> String {
    let asked = Instant::now();
    loop {
        an_hour_goes_by(mirroring).await;
        let (_, tagged) = mirroring.pulled("1.0");
        if tagged == index || asked.elapsed() > Duration::from_secs(60) {
            return tagged;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tag_on_an_index_moves_once_the_image_for_the_platform_pulled_is_judged() {
    let sigstore = OwnSigstore::new();
    let (upstream, image, _) = Upstream::holding_an_index();
    let mirroring = Mirroring::of(upstream, &sigstore).await;
    mirroring.pulled("1.0");
    mirroring.pulled(&digest_of(&image));
    let (index, amd64) = {
        let mut upstream = mirroring
            .upstream
            .lock()
            .expect("no spec panics holding it");
        tagged_a_new_index(&mut upstream)
    };

    let index = String::from_utf8(index).expect("an index is text");

    let tagged = tagged_at_last(&mirroring, &index).await;

    assert_eq!(tagged, index);
    assert!(is_judged(&mirroring, &digest_of(&amd64)).await);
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

/// A chart of its own.
fn chart(upstream: &mut Upstream) -> Vec<u8> {
    let config = json!({ "name": "app", "version": Uuid::now_v7() });
    let config = config.to_string().into_bytes();
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": upstream.blob("application/vnd.cncf.helm.config.v1+json", &config),
        "layers": [
            upstream.blob("application/vnd.cncf.helm.chart.content.v1.tar+gzip", &no_file()),
        ],
    });
    let manifest = manifest.to_string().into_bytes();
    upstream.manifest(&digest_of(&manifest), IMAGE, &manifest);
    manifest
}

/// Tags `1.0` an index listing each of `listed`, of `media_type`, without a platform; answers the
/// index.
fn tagged_an_index_of(upstream: &mut Upstream, media_type: &str, listed: &[&[u8]]) -> Vec<u8> {
    let listed: Vec<_> = listed
        .iter()
        .map(|listed| json!({ "mediaType": media_type, "digest": digest_of(listed), "size": listed.len() }))
        .collect();
    let index = json!({ "schemaVersion": 2, "mediaType": INDEX, "manifests": listed });
    let index = index.to_string().into_bytes();
    upstream.manifest("1.0", INDEX, &index);
    index
}

/// Has the remote of `mirroring` serve what policy would refuse.
async fn without_enforcing(mirroring: &Mirroring) {
    let pool = mirroring.registry.database.pool().await;
    sqlx::query("UPDATE repository SET is_enforcement_enabled = false WHERE name = $1")
        .bind(MIRROR)
        .execute(&pool)
        .await
        .expect("the remote no longer enforces policy");
}

/// Has the remote hold `artefact`, once there is nothing left to read of it.
async fn held_and_read(mirroring: &Mirroring, artefact: &[u8]) {
    let digest = digest_of(artefact);
    mirroring.pulled(&digest);
    let pool = mirroring.registry.database.pool().await;
    let asked = Instant::now();
    loop {
        let digests = std::slice::from_ref(&digest);
        let unsettled =
            vauban_outbox::unsettled_among(&pool, ARTEFACT_INGESTED, COMPOSITION, digests).await;
        if unsettled.expect("the outbox is readable").is_empty() {
            return;
        }
        assert!(
            asked.elapsed() < Duration::from_secs(60),
            "{digest} is read"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Whether `1.0` names `artefact` in the remote within 30 s, an hour going by between pulls.
async fn follows_onto(mirroring: &Mirroring, artefact: &[u8]) -> bool {
    follows_within(Duration::from_secs(30), mirroring, artefact).await
}

async fn follows_within(within: Duration, mirroring: &Mirroring, artefact: &[u8]) -> bool {
    let pool = mirroring.registry.database.pool().await;
    let asked = Instant::now();
    while asked.elapsed() < within {
        an_hour_goes_by(mirroring).await;
        mirroring.pulled("1.0");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let named: String = sqlx::query_scalar(
            "SELECT artefact.digest FROM tag
             JOIN artefact ON artefact.id = tag.artefact_id
             JOIN repository ON repository.id = tag.repository_id
             WHERE repository.name = $1 AND tag.name = '1.0'",
        )
        .bind(MIRROR)
        .fetch_one(&pool)
        .await
        .expect("the remote holds the tag");
        if named == digest_of(artefact) {
            return true;
        }
    }
    false
}

/// A remote holding the chart `1.0` names, and another its upstream then tags `1.0`.
async fn a_chart_and_the_next_one_held(is_enforcing: bool) -> (Mirroring, Vec<u8>) {
    let mut upstream = Upstream::default();
    let first = chart(&mut upstream);
    upstream.manifest("1.0", IMAGE, &first);
    let next = chart(&mut upstream);
    let mirroring = Mirroring::of(upstream, &OwnSigstore::new()).await;
    if !is_enforcing {
        without_enforcing(&mirroring).await;
    }
    mirroring.pulled("1.0");
    held_and_read(&mirroring, &next).await;
    mirroring
        .upstream
        .lock()
        .expect("no spec panics holding it")
        .manifest("1.0", IMAGE, &next);
    (mirroring, next)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tag_moves_onto_a_chart_the_remote_already_holds() {
    let (mirroring, next) = a_chart_and_the_next_one_held(false).await;

    assert!(follows_onto(&mirroring, &next).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tag_moves_onto_a_chart_already_held_where_policy_is_enforced() {
    let (mirroring, next) = a_chart_and_the_next_one_held(true).await;

    assert!(follows_onto(&mirroring, &next).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tag_on_an_index_moves_though_the_charts_it_lists_were_held_already() {
    let mut upstream = Upstream::default();
    let held = chart(&mut upstream);
    tagged_an_index_of(&mut upstream, IMAGE, &[&held]);
    let mirroring = Mirroring::of(upstream, &OwnSigstore::new()).await;
    without_enforcing(&mirroring).await;
    mirroring.pulled("1.0");
    held_and_read(&mirroring, &held).await;
    let index = {
        let mut upstream = mirroring
            .upstream
            .lock()
            .expect("no spec panics holding it");
        let new = chart(&mut upstream);
        tagged_an_index_of(&mut upstream, IMAGE, &[&held, &new])
    };

    assert!(follows_onto(&mirroring, &index).await);
}

/// An index of an image of its own for amd64.
fn index_of_an_image(upstream: &mut Upstream) -> Vec<u8> {
    let image = image_for(upstream, "amd64");
    let index = json!({
        "schemaVersion": 2, "mediaType": INDEX,
        "manifests": [{
            "mediaType": IMAGE, "digest": digest_of(&image), "size": image.len(),
            "platform": { "architecture": "amd64", "os": "linux" },
        }],
    });
    let index = index.to_string().into_bytes();
    upstream.manifest(&digest_of(&index), INDEX, &index);
    index
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tag_on_an_index_of_indexes_moves_though_one_it_lists_was_held_already() {
    let mut upstream = Upstream::default();
    let held = index_of_an_image(&mut upstream);
    tagged_an_index_of(&mut upstream, INDEX, &[&held]);
    let mirroring = Mirroring::of(upstream, &OwnSigstore::new()).await;
    without_enforcing(&mirroring).await;
    mirroring.pulled("1.0");
    held_and_read(&mirroring, &held).await;
    let index = {
        let mut upstream = mirroring
            .upstream
            .lock()
            .expect("no spec panics holding it");
        let new = index_of_an_image(&mut upstream);
        tagged_an_index_of(&mut upstream, INDEX, &[&held, &new])
    };

    assert!(follows_onto(&mirroring, &index).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_refresh_has_every_artefact_a_tag_waits_for_judged() {
    let mut upstream = Upstream::default();
    let held = chart(&mut upstream);
    tagged_an_index_of(&mut upstream, IMAGE, &[&held]);
    let next = [chart(&mut upstream), chart(&mut upstream)];
    let mirroring = Mirroring::of(upstream, &OwnSigstore::new()).await;
    without_enforcing(&mirroring).await;
    mirroring.pulled("1.0");
    held_and_read(&mirroring, &held).await;
    for chart in &next {
        held_and_read(&mirroring, chart).await;
    }
    tagged_an_index_of(
        &mut mirroring
            .upstream
            .lock()
            .expect("no spec panics holding it"),
        IMAGE,
        &[&next[0], &next[1]],
    );
    an_hour_goes_by(&mirroring).await;

    mirroring.pulled("1.0");

    assert!(is_judged_at_last(&mirroring, &digest_of(&next[0])).await);
    assert!(is_judged_at_last(&mirroring, &digest_of(&next[1])).await);
}

/// Whether a verdict is kept for `digest` in the remote within 15 s.
async fn is_judged_at_last(mirroring: &Mirroring, digest: &str) -> bool {
    let asked = Instant::now();
    while asked.elapsed() < Duration::from_secs(15) {
        if is_judged(mirroring, digest).await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// Has `work` give up reading `artefact` as soon as the remote of `mirroring` holds it.
async fn reading_given_up(mirroring: &Mirroring, artefact: &[u8]) {
    let database = &mirroring.registry.database;
    let given_up = format!(
        "CREATE FUNCTION vauban.given_up() RETURNS trigger LANGUAGE plpgsql AS
           'BEGIN NEW.parked_at := now(); RETURN NEW; END';
         CREATE TRIGGER given_up BEFORE INSERT ON vauban.outbox FOR EACH ROW
           WHEN (NEW.topic = '{ARTEFACT_INGESTED}' AND NEW.payload ->> 'digest' = '{}')
           EXECUTE FUNCTION vauban.given_up();",
        digest_of(artefact)
    );
    database.as_superuser(&given_up).await;
    mirroring.pulled(&digest_of(artefact));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tag_stays_while_the_reading_of_the_image_its_upstream_names_is_given_up() {
    let (mut upstream, _) = Upstream::holding_an_image();
    let next = image_for(&mut upstream, "amd64");
    let mirroring = Mirroring::of(upstream, &OwnSigstore::new()).await;
    without_enforcing(&mirroring).await;
    mirroring.pulled("1.0");
    reading_given_up(&mirroring, &next).await;
    mirroring
        .upstream
        .lock()
        .expect("no spec panics holding it")
        .manifest("1.0", IMAGE, &next);

    let follows = follows_within(Duration::from_secs(10), &mirroring, &next).await;

    let is_asked_for: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM verdict_wanted WHERE artefact_digest = $1)",
    )
    .bind(digest_of(&next))
    .fetch_one(&mirroring.registry.database.pool().await)
    .await
    .expect("the requests are readable");
    assert_eq!((is_asked_for, follows), (true, false));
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
