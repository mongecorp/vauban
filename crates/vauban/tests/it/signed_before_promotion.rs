//! An image is signed where no signature is required, then promoted to a repository that requires
//! one: it is pulled there, and its signature is found there under its tag, as cosign looks for it;
//! and is refused there once the algorithm it was signed with is no longer accepted.

use std::io::Write;
use std::time::{Duration, Instant};

use serde_json::json;
use sha2::{Digest as _, Sha256};
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::postgres::PostgresPolicies;
use vauban_provenance::application::port::TrustPolicies;
use vauban_provenance::domain::{TrustDeclaration, TrustPolicy};
use vauban_provenance::infrastructure::PostgresTrustPolicies;

use crate::own_sigstore::{CERTIFIED_FROM, OwnSigstore};
use crate::served_registry::{Answer, ServedRegistry};

const BUILT: &str = "team/built";
const RELEASED: &str = "team/released";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const CYCLONEDX: &str = "application/vnd.cyclonedx+json";
/// One Debian package, installed: a composition Vauban reads whole.
const INSTALLED: &str = "Package: left-pad\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\nMaintainer: a\nDescription: b\n\n";
const DEBIAN: &str = "ID=debian\nVERSION_ID=\"12\"\n";

/// The registry, where only [`RELEASED`] requires a signature by the specs' own signer, and
/// enforces policy on what is pulled from it.
struct RequiringASignature {
    registry: ServedRegistry,
    sigstore: OwnSigstore,
    _trusted_root: NamedTempFile,
}

async fn requiring_a_signature_in_released() -> RequiringASignature {
    let sigstore = OwnSigstore::new();
    let mut trusted_root = NamedTempFile::new().expect("a temporary file");
    trusted_root
        .write_all(&sigstore.trusted_root())
        .expect("the trusted root is written");
    let registry = ServedRegistry::trusting(&[BUILT, RELEASED], trusted_root.path()).await;
    let pool = registry.database.pool().await;
    let signed = AuthoredRule {
        id: "signed".to_owned(),
        author: "operator".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![BUILT.to_owned()],
        rule: Rule::SignatureRequired,
    };
    PostgresPolicies::new(pool.clone())
        .supersede(0, &Policy::new(vec![signed]).expect("one rule"))
        .await
        .expect("the policy is kept");
    let released = sqlx::query_scalar("SELECT id FROM repository WHERE name = $1")
        .bind(RELEASED)
        .fetch_one(&pool)
        .await
        .expect("the repository is declared");
    let trust = TrustPolicy {
        repository: released,
        version: 1,
        signers: vec![OwnSigstore::signer()],
        workflows: Vec::new(),
        keys: vec![],
        algorithms: None,
    };
    PostgresTrustPolicies::new(pool.clone())
        .keep(&trust, RELEASED)
        .await
        .expect("the trust policy is kept");
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(RELEASED)
        .execute(&pool)
        .await
        .expect("the repository enforces policy");
    RequiringASignature {
        registry,
        sigstore,
        _trusted_root: trusted_root,
    }
}

fn debian_layer() -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());
    for (path, content) in [
        ("var/lib/dpkg/status", INSTALLED),
        ("etc/os-release", DEBIAN),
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

/// Pushes an image of one Debian package into [`BUILT`], and answers its digest.
fn built_image(registry: &ServedRegistry) -> String {
    let config = json!({ "architecture": "amd64", "os": "linux", "rootfs": { "type": "layers", "diff_ids": [] } })
        .to_string();
    let (config, layer) = (config.as_bytes(), debian_layer());
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(BUILT, config), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(BUILT, &layer), "size": layer.len(),
        }],
    });
    registry.pushes(BUILT, IMAGE, &manifest.to_string())
}

fn signature_tag(image: &str) -> String {
    format!("{}.sig", image.replace(':', "-"))
}

/// Signs `image` in [`BUILT`] as cosign 2 does, waits for `work` to have verified it, and answers
/// the manifest its signature is stored in.
async fn signed_in_built(signing: &RequiringASignature, image: &str) -> String {
    let signed = signing
        .sigstore
        .image_signed_under_tag(image.parse().expect("a digest"), CERTIFIED_FROM + 60);
    let registry = &signing.registry;
    registry.uploads(BUILT, b"{}");
    registry.uploads(BUILT, &signed.payload);
    let path = format!("/v2/{BUILT}/manifests/{}", signature_tag(image));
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
        .bind(image)
        .fetch_optional(&pool)
        .await
        .expect("signature facts are readable");
        is_verified = verified.is_some();
    }
    assert!(is_verified, "work verified the signature within 20 s");
    String::from_utf8(signed.manifest).expect("a JSON manifest is UTF-8")
}

/// What promoting `image` from [`BUILT`] to [`RELEASED`] is answered once `work` has evaluated it.
fn promoted(registry: &ServedRegistry, image: &str) -> Answer {
    let promotion = json!({ "source": BUILT, "target": RELEASED, "digest": image, "tag": "1.0" });
    let asked = Instant::now();
    loop {
        let answer = registry.asks(
            "POST",
            "/api/promotions",
            "application/json",
            promotion.to_string().as_bytes(),
        );
        let is_awaited = [
            "composition-not-recorded",
            "findings-not-matched",
            "attachments-not-read",
        ]
        .iter()
        .any(|awaited| answer.body.contains(awaited));
        if !is_awaited || asked.elapsed() > Duration::from_secs(20) {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[tokio::test]
async fn an_image_signed_where_no_signature_is_required_is_pulled_where_it_is_promoted() {
    let signing = requiring_a_signature_in_released().await;
    let image = built_image(&signing.registry);
    signed_in_built(&signing, &image).await;

    let answer = promoted(&signing.registry, &image);
    assert_eq!(answer.status, 201, "{}", answer.body);

    let pulled = signing
        .registry
        .asks("GET", &format!("/v2/{RELEASED}/manifests/1.0"), IMAGE, b"");
    assert_eq!(pulled.status, 200, "{}", pulled.body);
}

/// [`RELEASED`] trusts whom it did, and accepts no signature resting on ECDSA P-256 any more.
async fn withdrawing_p256(signing: &RequiringASignature) {
    let pool = signing.registry.database.pool().await;
    let released = sqlx::query_scalar("SELECT id FROM repository WHERE name = $1")
        .bind(RELEASED)
        .fetch_one(&pool)
        .await
        .expect("the repository is declared");
    let policies = PostgresTrustPolicies::new(pool);
    let trusting = policies.current(released).await.expect("trust is readable");
    let declaration = TrustDeclaration {
        signers: trusting.signers.clone(),
        workflows: Vec::new(),
        keys: Vec::new(),
        algorithms: Some(vec!["ecdsa-p384".to_owned(), "ed25519".to_owned()]),
    };
    let withdrawn = trusting
        .declared(declaration)
        .expect("a trustworthy declaration");
    policies
        .keep(&withdrawn, RELEASED)
        .await
        .expect("the trust policy is kept");
}

const NAMING_P256: &str = "It is signed with ECDSA P-256, which team/released does not accept.";

#[tokio::test]
async fn an_image_pulled_is_refused_naming_its_algorithm_once_that_is_withdrawn() {
    let signing = requiring_a_signature_in_released().await;
    let image = built_image(&signing.registry);
    signed_in_built(&signing, &image).await;
    let answer = promoted(&signing.registry, &image);
    assert_eq!(answer.status, 201, "{}", answer.body);
    let pull = || {
        let path = format!("/v2/{RELEASED}/manifests/1.0");
        signing.registry.asks("GET", &path, IMAGE, b"")
    };
    assert_eq!(pull().status, 200);

    withdrawing_p256(&signing).await;

    let refused = pull();
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert!(refused.body.contains(NAMING_P256), "{}", refused.body);
}

#[tokio::test]
async fn an_image_is_not_promoted_where_the_algorithm_it_is_signed_with_is_withdrawn() {
    let signing = requiring_a_signature_in_released().await;
    let image = built_image(&signing.registry);
    signed_in_built(&signing, &image).await;
    withdrawing_p256(&signing).await;

    let answer = promoted(&signing.registry, &image);

    assert_eq!(answer.status, 403, "{}", answer.body);
    let denial: serde_json::Value = serde_json::from_str(&answer.body).expect("a problem");
    let href = denial["links"]["denial"]["href"]
        .as_str()
        .expect("its denial is linked");
    let denial = signing.registry.reads_signed_in(href);
    assert!(
        denial.body.contains(r#""signatureAlgorithm":"ecdsa-p256""#),
        "{}",
        denial.body
    );
}

#[tokio::test]
async fn its_signature_is_found_under_its_tag_where_it_is_promoted() {
    let signing = requiring_a_signature_in_released().await;
    let image = built_image(&signing.registry);
    let signature = signed_in_built(&signing, &image).await;

    let answer = promoted(&signing.registry, &image);
    assert_eq!(answer.status, 201, "{}", answer.body);

    let found = signing.registry.asks(
        "GET",
        &format!("/v2/{RELEASED}/manifests/{}", signature_tag(&image)),
        IMAGE,
        b"",
    );
    assert_eq!((found.status, found.body), (200, signature));
}

/// Pushes a Helm chart into [`BUILT`], and answers its digest.
fn built_chart(registry: &ServedRegistry) -> String {
    let config = br#"{"name":"hello","version":"1.0.0","apiVersion":"v2"}"#;
    let chart = b"\x1f\x8b a chart";
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.cncf.helm.config.v1+json",
            "digest": registry.uploads(BUILT, config), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
            "digest": registry.uploads(BUILT, chart), "size": chart.len(),
        }],
    });
    registry.pushes(BUILT, IMAGE, &manifest.to_string())
}

#[tokio::test]
async fn a_chart_signed_where_no_signature_is_required_is_pulled_where_it_is_promoted() {
    let signing = requiring_a_signature_in_released().await;
    let chart = built_chart(&signing.registry);
    signed_in_built(&signing, &chart).await;

    let answer = promoted(&signing.registry, &chart);
    assert_eq!(answer.status, 201, "{}", answer.body);

    let pulled = signing
        .registry
        .asks("GET", &format!("/v2/{RELEASED}/manifests/1.0"), IMAGE, b"");
    assert_eq!(pulled.status, 200, "{}", pulled.body);
}

#[tokio::test]
async fn an_unsigned_chart_is_not_promoted_where_a_signature_is_required() {
    let signing = requiring_a_signature_in_released().await;
    let chart = built_chart(&signing.registry);

    let answer = promoted(&signing.registry, &chart);

    let refused: serde_json::Value = serde_json::from_str(&answer.body).expect("a problem");
    assert_eq!(
        (
            answer.status,
            &refused["rule"],
            refused["explanation"]
                .as_str()
                .map(|told| told.starts_with("It is unsigned"))
        ),
        (403, &json!("signed"), Some(true)),
        "{}",
        answer.body
    );
}

/// Adds to the policy in force a rule that wants an artefact's components known, but in [`BUILT`].
async fn wanting_components_known_in_released(signing: &RequiringASignature) {
    let pool = signing.registry.database.pool().await;
    let policies = PostgresPolicies::new(pool);
    let (version, in_force) = policies.current().await.expect("the policy is readable");
    let mut rules = in_force.rules().to_vec();
    rules.push(AuthoredRule {
        id: "known-components".to_owned(),
        author: "operator".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![BUILT.to_owned()],
        rule: Rule::ComponentsKnown,
    });
    policies
        .supersede(version, &Policy::new(rules).expect("two rules"))
        .await
        .expect("the policy is kept");
}

#[tokio::test]
async fn a_signed_chart_is_not_promoted_where_its_components_must_be_known_and_none_are() {
    let signing = requiring_a_signature_in_released().await;
    wanting_components_known_in_released(&signing).await;
    let chart = built_chart(&signing.registry);
    signed_in_built(&signing, &chart).await;

    let answer = promoted(&signing.registry, &chart);

    let refused: serde_json::Value = serde_json::from_str(&answer.body).expect("a problem");
    assert_eq!(
        (
            answer.status,
            &refused["rule"],
            refused["explanation"].is_string()
        ),
        (403, &json!("known-components"), true),
        "{}",
        answer.body
    );
}

/// Pushes into [`BUILT`] an SBOM naming one component, as a referrer of `subject`, and answers its
/// digest.
fn sbom_in_built(registry: &ServedRegistry, subject: &str) -> String {
    let document = json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [{ "type": "library", "name": "left-pad", "purl": "pkg:npm/left-pad@1.0.0" }],
    })
    .to_string();
    let config = b"{}";
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE, "artifactType": CYCLONEDX,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": registry.uploads(BUILT, config), "size": config.len(),
        },
        "layers": [{
            "mediaType": CYCLONEDX,
            "digest": registry.uploads(BUILT, document.as_bytes()), "size": document.len(),
        }],
        "subject": { "mediaType": IMAGE, "digest": subject, "size": 1 },
    });
    registry.pushes(BUILT, IMAGE, &manifest.to_string())
}

#[tokio::test]
async fn a_signed_chart_with_its_signed_sbom_is_pulled_where_its_components_must_be_known() {
    let signing = requiring_a_signature_in_released().await;
    wanting_components_known_in_released(&signing).await;
    let chart = built_chart(&signing.registry);
    signed_in_built(&signing, &chart).await;
    let sbom = sbom_in_built(&signing.registry, &chart);
    signed_in_built(&signing, &sbom).await;

    let answer = promoted(&signing.registry, &chart);
    assert_eq!(answer.status, 201, "{}", answer.body);

    let pulled = signing
        .registry
        .asks("GET", &format!("/v2/{RELEASED}/manifests/1.0"), IMAGE, b"");
    assert_eq!(pulled.status, 200, "{}", pulled.body);
}

const SIMPLE_SIGNING: &str = "application/vnd.dev.cosign.simplesigning.v1+json";

fn digest_of(content: &[u8]) -> String {
    let hex: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// Pushes into [`BUILT`], under `image`'s signature tag, a signature `work` owes a reading it does
/// not come to by itself.
async fn signature_not_read_yet(registry: &ServedRegistry, image: &str) -> String {
    let layer = b"signed by nobody";
    let config = b"{}";
    let signature = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(BUILT, config), "size": config.len(),
        },
        "layers": [{
            "mediaType": SIMPLE_SIGNING,
            "digest": registry.uploads(BUILT, layer), "size": layer.len(),
        }],
    })
    .to_string();
    let path = format!("/v2/{BUILT}/manifests/{}", signature_tag(image));
    let pushed = registry.asks("PUT", &path, IMAGE, signature.as_bytes());
    assert_eq!(pushed.status, 201, "{}", pushed.body);
    let signature = digest_of(signature.as_bytes());
    owed_a_reading(registry, &signature).await;
    signature
}

/// Has `work` owe `manifest`, held in [`BUILT`], a reading it does not come to by itself.
async fn owed_a_reading(registry: &ServedRegistry, manifest: &str) {
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, 'artefact.ingested', $2, now() + interval '1 hour')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(json!({ "repository": BUILT, "digest": manifest, "media_type": IMAGE }))
    .execute(&registry.database.pool().await)
    .await
    .expect("a reading is owed");
}

/// Has `work` give up every reading of `manifest`, once it has opened their deliveries, locking its
/// events before their deliveries, in the order `work` does.
async fn reading_given_up(registry: &ServedRegistry, manifest: &str) {
    let pool = registry.database.pool().await;
    deliveries_opened(&pool, manifest).await;
    let mut transaction = pool.begin().await.expect("a transaction opens");
    for given_up in [
        "SELECT id FROM outbox WHERE payload ->> 'digest' = $1 ORDER BY id FOR UPDATE",
        "UPDATE outbox SET parked_at = now() WHERE payload ->> 'digest' = $1",
        "UPDATE outbox_delivery SET parked_at = now()
          WHERE event_id IN (SELECT id FROM outbox WHERE payload ->> 'digest' = $1)",
    ] {
        sqlx::query(given_up)
            .bind(manifest)
            .execute(&mut *transaction)
            .await
            .expect("the reading is given up");
    }
    transaction.commit().await.expect("the reading is given up");
}

/// Waits, 10 s at most, for `work` to have opened the deliveries of every event on `manifest`: one
/// opened later would copy the event as it was before it was parked.
async fn deliveries_opened(pool: &sqlx::PgPool, manifest: &str) {
    let waited = Instant::now();
    while waited.elapsed() < Duration::from_secs(10) {
        let unopened: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM outbox o
             WHERE payload ->> 'digest' = $1
               AND NOT EXISTS (SELECT 1 FROM outbox_delivery d WHERE d.event_id = o.id)",
        )
        .bind(manifest)
        .fetch_one(pool)
        .await
        .expect("the outbox is readable");
        if unopened == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// What promoting `image` from [`BUILT`] to [`RELEASED`] is answered, asked once.
fn asked_to_promote(registry: &ServedRegistry, image: &str) -> Answer {
    let promotion = json!({ "source": BUILT, "target": RELEASED, "digest": image, "tag": "1.0" });
    registry.asks(
        "POST",
        "/api/promotions",
        "application/json",
        promotion.to_string().as_bytes(),
    )
}

#[tokio::test]
async fn a_promotion_refused_as_unsigned_is_told_to_ask_later_once_a_signature_is_pushed_and_not_read()
 {
    let signing = requiring_a_signature_in_released().await;
    let (chart, _) = refused_then_signed(&signing).await;

    let answer = asked_to_promote(&signing.registry, &chart);

    assert_eq!(
        (answer.status, answer.json()["reason"].clone()),
        (403, json!("attachments-not-read")),
        "{}",
        answer.body
    );
}

/// A chart refused as unsigned where it is promoted, then given a signature not read yet.
async fn refused_then_signed(signing: &RequiringASignature) -> (String, String) {
    let chart = built_chart(&signing.registry);
    let unsigned = asked_to_promote(&signing.registry, &chart);
    assert_eq!(unsigned.status, 403, "{}", unsigned.body);
    let signature = signature_not_read_yet(&signing.registry, &chart).await;
    (chart, signature)
}

#[tokio::test]
async fn a_promotion_is_refused_as_unsigned_again_once_the_reading_of_its_signature_is_given_up() {
    let signing = requiring_a_signature_in_released().await;
    let (chart, signature) = refused_then_signed(&signing).await;
    reading_given_up(&signing.registry, &signature).await;

    let answer = asked_to_promote(&signing.registry, &chart);

    assert_eq!(
        (answer.status, answer.json()["rule"].clone()),
        (403, json!("signed")),
        "{}",
        answer.body
    );
}

#[tokio::test]
async fn a_signed_chart_is_promoted_while_something_else_attached_to_it_is_not_read_yet() {
    let signing = requiring_a_signature_in_released().await;
    let chart = built_chart(&signing.registry);
    signed_in_built(&signing, &chart).await;
    let promoted_once = promoted(&signing.registry, &chart);
    assert_eq!(promoted_once.status, 201, "{}", promoted_once.body);
    signature_not_read_yet(&signing.registry, &chart).await;

    let answer = asked_to_promote(&signing.registry, &chart);

    assert_eq!(answer.status, 201, "{}", answer.body);
}

/// A chart signed in [`BUILT`], where [`RELEASED`] wants a signature and its components known.
async fn signed_chart_wanting_components_known(signing: &RequiringASignature) -> String {
    wanting_components_known_in_released(signing).await;
    let chart = built_chart(&signing.registry);
    signed_in_built(signing, &chart).await;
    chart
}

#[tokio::test]
async fn a_promotion_is_told_to_ask_later_while_the_sbom_attached_to_a_signed_chart_is_not_read() {
    let signing = requiring_a_signature_in_released().await;
    let chart = signed_chart_wanting_components_known(&signing).await;
    let sbom = sbom_in_built(&signing.registry, &chart);
    owed_a_reading(&signing.registry, &sbom).await;

    let answer = asked_to_promote(&signing.registry, &chart);

    assert_eq!(
        (answer.status, answer.json()["reason"].clone()),
        (403, json!("attachments-not-read")),
        "{}",
        answer.body
    );
}

#[tokio::test]
async fn a_promotion_is_told_to_ask_later_while_the_signature_of_a_chart_s_sbom_is_not_read() {
    let signing = requiring_a_signature_in_released().await;
    let chart = signed_chart_wanting_components_known(&signing).await;
    let sbom = sbom_in_built(&signing.registry, &chart);
    signature_not_read_yet(&signing.registry, &sbom).await;

    let answer = asked_to_promote(&signing.registry, &chart);

    assert_eq!(
        (answer.status, answer.json()["reason"].clone()),
        (403, json!("attachments-not-read")),
        "{}",
        answer.body
    );
}

#[tokio::test]
async fn a_signed_chart_is_refused_for_its_unknown_components_once_the_reading_of_its_sbom_is_given_up()
 {
    let signing = requiring_a_signature_in_released().await;
    let chart = signed_chart_wanting_components_known(&signing).await;
    let sbom = sbom_in_built(&signing.registry, &chart);
    owed_a_reading(&signing.registry, &sbom).await;
    reading_given_up(&signing.registry, &sbom).await;

    let answer = promoted(&signing.registry, &chart);

    assert_eq!(
        (answer.status, answer.json()["rule"].clone()),
        (403, json!("known-components")),
        "{}",
        answer.body
    );
}
