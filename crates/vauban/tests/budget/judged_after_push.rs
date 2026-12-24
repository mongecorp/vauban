//! An image of about a thousand Debian packages, pushed to Vauban, is composed, matched against the
//! advisories held and judged within a minute, at the 95th percentile.

use std::time::{Duration, Instant};

use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_intel::application::port::AdvisorySets;
use vauban_intel::domain::Advisory;
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::percentile::{SAMPLES, p95};
use crate::served_registry::ServedRegistry;

const APP: &str = "budget/pushed";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const JUDGED_WITHIN: Duration = Duration::from_secs(60);
/// The packages each image holds.
const PACKAGES: usize = 1_000;
/// One package in this many has an advisory against the version every image holds.
const AFFECTED_ONE_IN: usize = 20;
/// The advisories held besides those, against packages no image holds.
const OTHER_ADVISORIES: usize = 10_000;

fn package(n: usize) -> String {
    format!("budget-pushed-{n:04}")
}

/// A dpkg database of [`PACKAGES`] installed packages, at a version of `image`'s own.
fn status_of(image: usize) -> String {
    (0..PACKAGES)
        .map(|n| {
            format!(
                "Package: {}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.{image}\nMaintainer: a\nDescription: b\n\n",
                package(n)
            )
        })
        .collect()
}

fn layer(status: &str) -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());
    for (path, content) in [
        ("var/lib/dpkg/status", status),
        ("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n"),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        archive
            .append_data(&mut header, path, content.as_bytes())
            .expect("a file is archived");
    }
    archive.into_inner().expect("a layer")
}

/// Uploads and pushes into [`APP`] the image numbered `image`, and answers its digest.
fn pushed(registry: &ServedRegistry, image: usize) -> String {
    let config = json!({ "architecture": "amd64", "os": "linux", "rootfs": { "type": "layers", "diff_ids": [] } })
        .to_string();
    let layer = layer(&status_of(image));
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(APP, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(APP, &layer), "size": layer.len(),
        }],
    });
    registry.pushes(APP, IMAGE, &manifest.to_string())
}

fn advisory(package: &str, n: usize) -> Advisory {
    let json = json!({
        "id": format!("BUDGET-PUSHED-{n}"),
        "modified": "2026-12-01T00:00:00Z",
        "affected": [{
            "package": { "ecosystem": "Debian:12", "name": package },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "2.0" }] }],
        }],
    });
    Advisory::from_osv(json.to_string().as_bytes()).expect("an OSV record")
}

/// One advisory against every [`AFFECTED_ONE_IN`]th package, and [`OTHER_ADVISORIES`] against
/// packages no image holds, in one committed set.
async fn advisories_held(pool: &PgPool) {
    let affecting = (0..PACKAGES)
        .step_by(AFFECTED_ONE_IN)
        .map(|n| advisory(&package(n), n));
    let others =
        (0..OTHER_ADVISORIES).map(|n| advisory(&format!("budget-other-{n}"), PACKAGES + n));
    let advisories: Vec<Advisory> = affecting.chain(others).collect();
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(set, "Debian", &advisories)
        .await
        .expect("the advisories are kept");
    sets.commit(set).await.expect("the set commits");
}

/// [`APP`] enforces a policy refusing a critical finding, so what it holds is judged as it arrives,
/// and refused once its findings are matched: an advisory stating no severity counts as critical.
async fn enforced(pool: &PgPool) {
    let policy = Policy::new(vec![AuthoredRule {
        id: "no-critical".to_owned(),
        author: "operator".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::SeverityThreshold {
            minimum: Severity::Critical,
        },
    }])
    .expect("one rule");
    PostgresPolicies::new(pool.clone())
        .supersede(0, &policy)
        .await
        .expect("the policy is kept");
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(APP)
        .execute(pool)
        .await
        .expect("the repository enforces policy");
}

/// Whether a verdict refusing `digest` on its findings is kept: it was matched, then judged.
async fn is_judged(pool: &PgPool, digest: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM verdict
                         WHERE repository = $1 AND artefact_digest = $2 AND state = 'non_compliant')",
    )
    .bind(APP)
    .bind(digest)
    .fetch_one(pool)
    .await
    .expect("the verdicts are readable")
}

/// How long from the end of the push of `image` until a verdict on it is kept.
async fn judged_after_push(registry: &ServedRegistry, pool: &PgPool, image: usize) -> Duration {
    let digest = pushed(registry, image);
    let pushed_at = Instant::now();
    while !is_judged(pool, &digest).await {
        assert!(
            pushed_at.elapsed() < 2 * JUDGED_WITHIN,
            "image {image} is not judged {:?} after its push",
            2 * JUDGED_WITHIN
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    pushed_at.elapsed()
}

#[tokio::test]
async fn an_image_of_a_thousand_packages_is_judged_within_a_minute_of_its_push() {
    let registry = ServedRegistry::holding(&[APP]).await;
    let pool = registry.database.pool().await;
    enforced(&pool).await;
    advisories_held(&pool).await;
    let mut took = Vec::with_capacity(SAMPLES);
    for image in 0..SAMPLES {
        took.push(judged_after_push(&registry, &pool, image).await);
    }

    let p95 = p95(took);
    assert!(
        p95 < JUDGED_WITHIN,
        "p95 {p95:?} over {SAMPLES} images of {PACKAGES} packages each, one after another, the images \
         pushed before each one held, {} advisories held",
        PACKAGES / AFFECTED_ONE_IN + OTHER_ADVISORIES
    );
}
