//! An image Vauban could not read, and a chart it reads nothing of, are judged on the SBOM their
//! publisher supplied and signed, where their repository's composition rule accepts one and trusts
//! the signer; an advisory about what that SBOM claims refuses them at the next pull.

use std::io::Write;
use std::time::{Duration, Instant};

use serde_json::json;
use sqlx::PgPool;
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_intel::application::port::AdvisorySets;
use vauban_intel::domain::Advisory;
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::postgres::PostgresPolicies;
use vauban_provenance::application::port::TrustPolicies;
use vauban_provenance::domain::{Signer, TrustPolicy};
use vauban_provenance::infrastructure::PostgresTrustPolicies;

use crate::own_sigstore::{CERTIFIED_FROM, OwnSigstore};
use crate::served_registry::{Answer, ServedRegistry};

const APP: &str = "team/app";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const CYCLONEDX: &str = "application/vnd.cyclonedx+json";
pub(crate) const ZLIB: &str =
    "pkg:deb/debian/zlib1g@1.2.13?arch=amd64&distro=debian-12&upstream=zlib";

/// The registry, where [`APP`] trusts its own Sigstore's signer and enforces `composition`.
struct Supplying {
    registry: ServedRegistry,
    sigstore: OwnSigstore,
    _trusted_root: NamedTempFile,
}

fn composition_rule(accepts_signed_supply: bool) -> Rule {
    Rule::CompositionQuality {
        refuses_partial: false,
        accepts_signed_supply,
    }
}

async fn app_enforcing(composition: Rule) -> Supplying {
    let sigstore = OwnSigstore::new();
    let mut trusted_root = NamedTempFile::new().expect("a temporary file");
    trusted_root
        .write_all(&sigstore.trusted_root())
        .expect("the trusted root is written");
    let registry = ServedRegistry::trusting(&[APP], trusted_root.path()).await;
    let pool = registry.database.pool().await;
    let rule = |id: &str, rule: Rule| AuthoredRule {
        id: id.to_owned(),
        author: "operator".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule,
    };
    let policy = Policy::new(vec![
        rule("known-composition", composition),
        rule(
            "no-critical",
            Rule::SeverityThreshold {
                minimum: Severity::Critical,
            },
        ),
    ])
    .expect("distinct rules");
    PostgresPolicies::new(pool.clone())
        .supersede(0, &policy)
        .await
        .expect("the policy is kept");
    let app = sqlx::query_scalar("SELECT id FROM repository WHERE name = $1")
        .bind(APP)
        .fetch_one(&pool)
        .await
        .expect("the repository is declared");
    trusts(&pool, app, 1, vec![OwnSigstore::signer()]).await;
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(APP)
        .execute(&pool)
        .await
        .expect("the repository enforces policy");
    Supplying {
        registry,
        sigstore,
        _trusted_root: trusted_root,
    }
}

/// Has [`APP`] trust `signers` alone, from `version` of its trust policy on.
async fn trusts(pool: &PgPool, app: Uuid, version: i64, signers: Vec<Signer>) {
    let trust = TrustPolicy {
        repository: app,
        version,
        signers,
        keys: vec![],
        workflows: vec![],
        algorithms: None,
    };
    PostgresTrustPolicies::new(pool.clone())
        .keep(&trust, APP)
        .await
        .expect("the trust policy is kept");
}

fn manifest_of(
    registry: &ServedRegistry,
    layers: &[(&str, Vec<u8>)],
    extra: serde_json::Value,
) -> String {
    let config = json!({ "architecture": "amd64", "os": "linux", "rootfs": { "type": "layers", "diff_ids": [] } })
        .to_string();
    let layers: Vec<_> = layers
        .iter()
        .map(|(media_type, content)| {
            json!({ "mediaType": media_type, "digest": registry.uploads(APP, content), "size": content.len() })
        })
        .collect();
    let mut manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(APP, config.as_bytes()), "size": config.len(),
        },
        "layers": layers,
    });
    for (field, value) in extra.as_object().expect("fields") {
        manifest[field] = value.clone();
    }
    manifest.to_string()
}

/// An image holding a binary and no package database, `marked` apart: Vauban reads nothing in it.
fn unreadable_image(registry: &ServedRegistry, marked: &str) -> String {
    let mut archive = tar::Builder::new(Vec::new());
    let content = format!("\x7fELF {marked}");
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o755);
    archive
        .append_data(&mut header, "usr/bin/app", content.as_bytes())
        .expect("a file is archived");
    let layer = archive.into_inner().expect("a layer");
    let manifest = manifest_of(
        registry,
        &[("application/vnd.oci.image.layer.v1.tar", layer)],
        json!({}),
    );
    registry.pushes(APP, IMAGE, &manifest)
}

/// A Helm chart, `marked` apart, of which Vauban reads no component.
fn chart(registry: &ServedRegistry, marked: &str) -> String {
    let config =
        format!(r#"{{"name":"app","version":"1.0.0","apiVersion":"v2","description":"{marked}"}}"#);
    let content = format!("a chart {marked}");
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.cncf.helm.config.v1+json",
            "digest": registry.uploads(APP, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
            "digest": registry.uploads(APP, content.as_bytes()), "size": content.len(),
        }],
    });
    registry.pushes(APP, IMAGE, &manifest.to_string())
}

/// Pushes into [`APP`] an SBOM claiming zlib, as a referrer of `subject`, and answers its digest.
fn sbom_about(registry: &ServedRegistry, subject: &str) -> String {
    sbom_claiming(registry, subject, &[ZLIB])
}

/// An SBOM about `subject` claiming `purls`, pushed to [`APP`] as a referrer, and its digest.
fn sbom_claiming(registry: &ServedRegistry, subject: &str, purls: &[&str]) -> String {
    let components: Vec<_> = purls
        .iter()
        .map(|purl| json!({ "type": "library", "name": "claimed", "purl": purl }))
        .collect();
    let document =
        json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": components })
            .to_string()
            .into_bytes();
    let manifest = manifest_of(
        registry,
        &[(CYCLONEDX, document)],
        json!({ "artifactType": CYCLONEDX, "subject": { "mediaType": IMAGE, "digest": subject, "size": 1 } }),
    );
    registry.pushes(APP, IMAGE, &manifest)
}

/// Signs `digest` in [`APP`] as cosign 2 does, and waits for `work` to have verified it.
async fn signed(supplying: &Supplying, digest: &str) {
    let signed = supplying
        .sigstore
        .image_signed_under_tag(digest.parse().expect("a digest"), CERTIFIED_FROM + 60);
    let registry = &supplying.registry;
    registry.uploads(APP, b"{}");
    registry.uploads(APP, &signed.payload);
    let tag = format!("{}.sig", digest.replace(':', "-"));
    let path = format!("/v2/{APP}/manifests/{tag}");
    let answer = registry.asks("PUT", &path, IMAGE, &signed.manifest);
    assert_eq!(answer.status, 201, "{}", answer.body);
    let pool = registry.database.pool().await;
    let asked = Instant::now();
    let mut is_verified = false;
    while !is_verified && asked.elapsed() < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let verified: Option<String> = sqlx::query_scalar(
            "SELECT identity FROM signature_fact WHERE artefact_digest = $1 AND refusal IS NULL",
        )
        .bind(digest)
        .fetch_optional(&pool)
        .await
        .expect("signature facts are readable");
        is_verified = verified.is_some();
    }
    assert!(is_verified, "work verified the signature within 20 s");
}

/// What a pull of `image` from [`APP`] is answered once it is judged.
fn pulled(registry: &ServedRegistry, image: &str) -> Answer {
    let path = format!("/v2/{APP}/manifests/{image}");
    let asked = Instant::now();
    loop {
        let answer = registry.asks("GET", &path, IMAGE, b"");
        if answer.status != 503 || asked.elapsed() > Duration::from_secs(20) {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// What a pull of `image` from [`APP`] is answered once it is answered other than `was`.
fn pulled_once_not(registry: &ServedRegistry, image: &str, was: u16) -> Answer {
    let asked = Instant::now();
    loop {
        let answer = pulled(registry, image);
        if answer.status != was || asked.elapsed() > Duration::from_secs(20) {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// An image Vauban could not read, and a signed SBOM about it, both held in [`APP`].
async fn supplied_and_signed(supplying: &Supplying) -> String {
    let image = unreadable_image(&supplying.registry, &Uuid::now_v7().to_string());
    let sbom = sbom_about(&supplying.registry, &image);
    signed(supplying, &sbom).await;
    image
}

/// Keeps, in a new advisory set, an advisory against every zlib of Debian 12, by its source package,
/// and answers its id.
pub(crate) async fn advisory_about_zlib(registry: &ServedRegistry) -> String {
    let id = format!("DSA-{}", Uuid::now_v7().simple());
    let record = json!({
        "id": id,
        "modified": "2026-12-01T00:00:00Z",
        "affected": [{
            "package": { "ecosystem": "Debian:12", "name": "zlib" },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }],
        }],
    });
    let advisory = Advisory::from_osv(record.to_string().as_bytes()).expect("an OSV record");
    let sets = PostgresAdvisorySets::new(registry.database.pool().await);
    let set = sets.open().await.expect("a set opens");
    sets.record(set, "Debian", &[advisory])
        .await
        .expect("the record is kept");
    sets.commit(set).await.expect("the set commits");
    id
}

#[tokio::test]
async fn an_image_vauban_could_not_read_is_pulled_on_a_signed_sbom_its_policy_accepts() {
    let supplying = app_enforcing(composition_rule(true)).await;
    let image = supplied_and_signed(&supplying).await;

    let answer = pulled_once_not(&supplying.registry, &image, 403);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn an_image_vauban_could_not_read_is_refused_where_its_policy_accepts_no_signed_sbom() {
    let supplying = app_enforcing(composition_rule(false)).await;
    let image = supplied_and_signed(&supplying).await;

    let answer = pulled(&supplying.registry, &image);

    assert_eq!(answer.status, 403, "{}", answer.body);
}

#[tokio::test]
async fn an_unsigned_sbom_leaves_an_image_vauban_could_not_read_refused() {
    let supplying = app_enforcing(composition_rule(true)).await;
    let image = unreadable_image(&supplying.registry, &Uuid::now_v7().to_string());
    sbom_about(&supplying.registry, &image);

    let answer = pulled(&supplying.registry, &image);

    assert_eq!(answer.status, 403, "{}", answer.body);
}

#[tokio::test]
async fn a_signed_sbom_about_another_image_counts_for_nothing() {
    let supplying = app_enforcing(composition_rule(true)).await;
    let image = unreadable_image(&supplying.registry, &Uuid::now_v7().to_string());
    let another = unreadable_image(&supplying.registry, &Uuid::now_v7().to_string());
    let sbom = sbom_about(&supplying.registry, &another);
    signed(&supplying, &sbom).await;

    let answer = pulled(&supplying.registry, &image);

    assert_eq!(answer.status, 403, "{}", answer.body);
}

#[tokio::test]
async fn an_image_refused_is_pulled_once_its_sbom_is_signed() {
    let supplying = app_enforcing(composition_rule(true)).await;
    let image = unreadable_image(&supplying.registry, &Uuid::now_v7().to_string());
    let sbom = sbom_about(&supplying.registry, &image);
    let refused = pulled(&supplying.registry, &image);
    assert_eq!(refused.status, 403, "{}", refused.body);
    signed(&supplying, &sbom).await;

    let answer = pulled_once_not(&supplying.registry, &image, 403);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn an_image_pulled_on_a_signed_sbom_is_refused_once_the_sbom_is_deleted() {
    let supplying = app_enforcing(composition_rule(true)).await;
    let image = unreadable_image(&supplying.registry, &Uuid::now_v7().to_string());
    let sbom = sbom_about(&supplying.registry, &image);
    signed(&supplying, &sbom).await;
    let served = pulled_once_not(&supplying.registry, &image, 403);
    assert_eq!(served.status, 200, "{}", served.body);
    let path = format!("/v2/{APP}/manifests/{sbom}");
    let deleted = supplying.registry.asks("DELETE", &path, IMAGE, b"");
    assert_eq!(deleted.status, 202, "{}", deleted.body);

    let answer = pulled_once_not(&supplying.registry, &image, 200);

    assert_eq!(answer.status, 403, "{}", answer.body);
}

#[tokio::test]
async fn an_advisory_about_what_a_signed_sbom_claims_refuses_the_next_pull_naming_it() {
    let supplying = app_enforcing(composition_rule(true)).await;
    let image = supplied_and_signed(&supplying).await;
    let served = pulled_once_not(&supplying.registry, &image, 403);
    assert_eq!(served.status, 200, "{}", served.body);

    let advisory = advisory_about_zlib(&supplying.registry).await;
    let answer = pulled(&supplying.registry, &image);

    assert_eq!(
        (answer.status, answer.body.contains(&advisory)),
        (403, true),
        "{}",
        answer.body
    );
}

#[tokio::test]
async fn what_an_advisory_affects_counts_an_image_judged_on_its_signed_sbom_as_not_searched_there()
{
    let supplying = app_enforcing(composition_rule(true)).await;
    let image = supplied_and_signed(&supplying).await;
    let served = pulled_once_not(&supplying.registry, &image, 403);
    assert_eq!(served.status, 200, "{}", served.body);
    let advisory = advisory_about_zlib(&supplying.registry).await;

    let affected = supplying
        .registry
        .reads_signed_in(&format!("/api/advisories/{advisory}/affected"))
        .json();

    assert_eq!(affected["judgedOnSupplied"], json!(1), "{affected}");
}

#[tokio::test]
async fn what_an_advisory_affects_lists_no_chart_as_an_image_without_a_package_database() {
    let supplying = app_enforcing(composition_rule(true)).await;
    let advisory = advisory_about_zlib(&supplying.registry).await;
    let chart = chart(&supplying.registry, &Uuid::now_v7().to_string());
    let sbom = sbom_about(&supplying.registry, &chart);
    signed(&supplying, &sbom).await;
    let refused = pulled_once_not(&supplying.registry, &chart, 200);
    assert_eq!(refused.status, 403, "{}", refused.body);
    supplying.registry.database.all_delivered().await;

    let affected = supplying
        .registry
        .reads_signed_in(&format!("/api/advisories/{advisory}/affected"));

    assert_eq!(affected.status, 200, "{}", affected.body);
    assert!(
        !affected.body.contains("no-package-database"),
        "{}",
        affected.body
    );
}

/// A chart pulled once, an advisory held against what its SBOM is to claim.
async fn chart_served_with_an_advisory(supplying: &Supplying) -> String {
    advisory_about_zlib(&supplying.registry).await;
    let chart = chart(&supplying.registry, &Uuid::now_v7().to_string());
    let served = pulled(&supplying.registry, &chart);
    assert_eq!(served.status, 200, "{}", served.body);
    chart
}

#[tokio::test]
async fn a_chart_is_refused_for_what_its_signed_sbom_claims_once_it_is_signed() {
    let supplying = app_enforcing(composition_rule(true)).await;
    let chart = chart_served_with_an_advisory(&supplying).await;
    let sbom = sbom_about(&supplying.registry, &chart);
    signed(&supplying, &sbom).await;

    let answer = pulled_once_not(&supplying.registry, &chart, 200);

    assert_eq!(answer.status, 403, "{}", answer.body);
}

#[tokio::test]
async fn a_chart_refused_on_its_signed_sbom_is_judged_without_it_once_it_is_deleted() {
    let supplying = app_enforcing(composition_rule(true)).await;
    let chart = chart_served_with_an_advisory(&supplying).await;
    let sbom = sbom_about(&supplying.registry, &chart);
    signed(&supplying, &sbom).await;
    let refused = pulled_once_not(&supplying.registry, &chart, 200);
    assert_eq!(refused.status, 403, "{}", refused.body);
    let path = format!("/v2/{APP}/manifests/{sbom}");
    let deleted = supplying.registry.asks("DELETE", &path, IMAGE, b"");
    assert_eq!(deleted.status, 202, "{}", deleted.body);

    let answer = pulled_once_not(&supplying.registry, &chart, 403);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn a_chart_is_not_judged_on_an_sbom_where_its_policy_accepts_none() {
    let supplying = app_enforcing(composition_rule(false)).await;
    let chart = chart_served_with_an_advisory(&supplying).await;
    let sbom = sbom_about(&supplying.registry, &chart);
    signed(&supplying, &sbom).await;

    let answer = pulled(&supplying.registry, &chart);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn a_chart_is_judged_on_its_signed_sbom_before_any_pull() {
    let supplying = app_enforcing(composition_rule(true)).await;
    advisory_about_zlib(&supplying.registry).await;
    let chart = chart(&supplying.registry, &Uuid::now_v7().to_string());
    let sbom = sbom_about(&supplying.registry, &chart);
    signed(&supplying, &sbom).await;

    let pool = supplying.registry.database.pool().await;
    let asked = Instant::now();
    let mut is_refused = false;
    while !is_refused && asked.elapsed() < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        is_refused = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM verdict
                             WHERE artefact_digest = $1 AND state = 'non_compliant')",
        )
        .bind(&chart)
        .fetch_one(&pool)
        .await
        .expect("the verdicts are readable");
    }
    assert!(
        is_refused,
        "judged on its SBOM within 20 s, though never pulled"
    );
}

#[tokio::test]
async fn a_chart_is_judged_without_its_sbom_once_its_repository_no_longer_trusts_the_signer() {
    let supplying = app_enforcing(composition_rule(true)).await;
    let chart = chart_served_with_an_advisory(&supplying).await;
    let sbom = sbom_about(&supplying.registry, &chart);
    signed(&supplying, &sbom).await;
    let refused = pulled_once_not(&supplying.registry, &chart, 200);
    assert_eq!(refused.status, 403, "{}", refused.body);
    let pool = supplying.registry.database.pool().await;
    let app = sqlx::query_scalar("SELECT id FROM repository WHERE name = $1")
        .bind(APP)
        .fetch_one(&pool)
        .await
        .expect("the repository is declared");

    trusts(&pool, app, 2, vec![]).await;

    let answer = pulled_once_not(&supplying.registry, &chart, 403);
    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn an_image_vauban_could_not_read_stands_on_an_sbom_syft_signed_where_partial_is_refused() {
    let supplying = app_enforcing(Rule::CompositionQuality {
        refuses_partial: true,
        accepts_signed_supply: true,
    })
    .await;
    let image = unreadable_image(&supplying.registry, &Uuid::now_v7().to_string());
    let sbom = sbom_claiming(
        &supplying.registry,
        &image,
        &[
            "pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1%2Bdeb12u1?arch=amd64&distro=debian-12.15&upstream=zlib",
            "pkg:deb/debian/adduser@3.134?arch=all&distro=debian-12.15",
        ],
    );
    signed(&supplying, &sbom).await;

    let answer = pulled_once_not(&supplying.registry, &image, 403);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn a_chart_refused_for_its_unknown_components_is_pulled_once_its_sbom_is_signed_until_deleted()
 {
    let supplying = app_enforcing(Rule::ComponentsKnown).await;
    let chart = chart(&supplying.registry, &Uuid::now_v7().to_string());
    let sbom = sbom_about(&supplying.registry, &chart);
    let unsigned = pulled(&supplying.registry, &chart);
    assert_eq!(unsigned.status, 403, "{}", unsigned.body);

    signed(&supplying, &sbom).await;
    let served = pulled_once_not(&supplying.registry, &chart, 403);
    assert_eq!(served.status, 200, "{}", served.body);

    let path = format!("/v2/{APP}/manifests/{sbom}");
    supplying.registry.asks("DELETE", &path, IMAGE, b"");
    let refused = pulled_once_not(&supplying.registry, &chart, 200);
    assert_eq!(refused.status, 403, "{}", refused.body);
}
