//! A multi-platform image is signed on its index alone: where a signature is required, each image
//! the index lists counts as signed when the repository holding both trusts the index's signer.

use std::io::Write;
use std::time::{Duration, Instant};

use serde_json::json;
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::postgres::PostgresPolicies;
use vauban_provenance::application::port::TrustPolicies;
use vauban_provenance::domain::{Signer, TrustPolicy};
use vauban_provenance::infrastructure::PostgresTrustPolicies;

use crate::own_sigstore::{CERTIFIED_FROM, OwnSigstore};
use crate::served_registry::{Answer, ServedRegistry};

const APP: &str = "team/app";
const OTHER: &str = "team/other";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";

/// The registry, where [`APP`] enforces a rule requiring a signature by whom it trusts.
struct RequiringASignature {
    registry: ServedRegistry,
    sigstore: OwnSigstore,
    _trusted_root: NamedTempFile,
}

async fn app_trusting(signer: Signer) -> RequiringASignature {
    let sigstore = OwnSigstore::new();
    let mut trusted_root = NamedTempFile::new().expect("a temporary file");
    trusted_root
        .write_all(&sigstore.trusted_root())
        .expect("the trusted root is written");
    let registry = ServedRegistry::trusting(&[APP, OTHER], trusted_root.path()).await;
    let pool = registry.database.pool().await;
    let signed = AuthoredRule {
        id: "signed".to_owned(),
        author: "operator".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::SignatureRequired,
    };
    PostgresPolicies::new(pool.clone())
        .supersede(0, &Policy::new(vec![signed]).expect("one rule"))
        .await
        .expect("the policy is kept");
    let app = sqlx::query_scalar("SELECT id FROM repository WHERE name = $1")
        .bind(APP)
        .fetch_one(&pool)
        .await
        .expect("the repository is declared");
    let trust = TrustPolicy {
        repository: app,
        version: 1,
        signers: vec![signer],
        keys: vec![],
    };
    PostgresTrustPolicies::new(pool.clone())
        .keep(&trust, APP)
        .await
        .expect("the trust policy is kept");
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(APP)
        .execute(&pool)
        .await
        .expect("the repository enforces policy");
    RequiringASignature {
        registry,
        sigstore,
        _trusted_root: trusted_root,
    }
}

fn stranger() -> Signer {
    Signer {
        identity: "https://git.example/stranger/.github/workflows/release.yml@refs/heads/main"
            .to_owned(),
        issuer: "https://token.actions.githubusercontent.com".to_owned(),
    }
}

/// Pushes an image into `repository`, and answers its digest.
fn image(registry: &ServedRegistry, repository: &str) -> String {
    let config =
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let layer = tar::Builder::new(Vec::new())
        .into_inner()
        .expect("an empty layer");
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(repository, config), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(repository, &layer), "size": layer.len(),
        }],
    });
    registry.pushes(repository, IMAGE, &manifest.to_string())
}

/// Pushes into `repository` an index listing `image` and its size, and answers its digest.
fn index_listing(registry: &ServedRegistry, repository: &str, image: &str) -> String {
    release_listing(registry, repository, image, "1.0")
}

/// Pushes into `repository` the index of `release` listing `image`, and answers its digest.
fn release_listing(
    registry: &ServedRegistry,
    repository: &str,
    image: &str,
    release: &str,
) -> String {
    let index = json!({
        "schemaVersion": 2, "mediaType": INDEX,
        "manifests": [{
            "mediaType": IMAGE, "digest": image, "size": 2,
            "platform": { "architecture": "amd64", "os": "linux" },
        }],
        "annotations": { "org.opencontainers.image.version": release },
    });
    registry.pushes(repository, INDEX, &index.to_string())
}

/// Signs `index` in `repository` as cosign 2 does, and waits for `work` to have verified it.
async fn signed(signing: &RequiringASignature, repository: &str, index: &str) {
    let signed = signing
        .sigstore
        .image_signed_under_tag(index.parse().expect("a digest"), CERTIFIED_FROM + 60);
    let registry = &signing.registry;
    registry.uploads(repository, b"{}");
    registry.uploads(repository, &signed.payload);
    let tag = format!("{}.sig", index.replace(':', "-"));
    let path = format!("/v2/{repository}/manifests/{tag}");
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
        .bind(index)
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

/// What a pull of `image` from [`APP`] is answered once it is no longer `refused`.
fn pulled_once_judged_again(registry: &ServedRegistry, image: &str) -> Answer {
    let asked = Instant::now();
    loop {
        let answer = pulled(registry, image);
        if answer.status != 403 || asked.elapsed() > Duration::from_secs(20) {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[tokio::test]
async fn an_image_its_index_lists_is_pulled_where_the_index_s_signer_is_trusted() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    let index = index_listing(&signing.registry, APP, &image);
    signed(&signing, APP, &index).await;

    let answer = pulled(&signing.registry, &image);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn an_image_its_index_lists_is_refused_where_the_index_s_signer_is_not_trusted() {
    let signing = app_trusting(stranger()).await;
    let image = image(&signing.registry, APP);
    let index = index_listing(&signing.registry, APP, &image);
    signed(&signing, APP, &index).await;

    let answer = pulled(&signing.registry, &image);

    assert_eq!(answer.status, 403, "{}", answer.body);
}

#[tokio::test]
async fn an_index_another_repository_holds_counts_for_nothing() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    image_held_in(&signing.registry, OTHER, &image);
    let index = index_listing(&signing.registry, OTHER, &image);
    signed(&signing, OTHER, &index).await;

    let answer = pulled(&signing.registry, &image);

    assert_eq!(answer.status, 403, "{}", answer.body);
}

#[tokio::test]
async fn an_image_refused_unsigned_is_pulled_once_its_index_is_signed() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    let index = index_listing(&signing.registry, APP, &image);
    let refused = pulled(&signing.registry, &image);
    assert_eq!(refused.status, 403, "{}", refused.body);
    signed(&signing, APP, &index).await;

    let answer = pulled_once_judged_again(&signing.registry, &image);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn an_image_pulled_on_its_index_s_signature_is_refused_once_the_index_is_deleted() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    let index = index_listing(&signing.registry, APP, &image);
    signed(&signing, APP, &index).await;
    let served = pulled(&signing.registry, &image);
    assert_eq!(served.status, 200, "{}", served.body);
    let path = format!("/v2/{APP}/manifests/{index}");
    let deleted = signing.registry.asks("DELETE", &path, INDEX, b"");
    assert_eq!(deleted.status, 202, "{}", deleted.body);

    let answer = pulled(&signing.registry, &image);

    assert_eq!(answer.status, 403, "{}", answer.body);
}

#[tokio::test]
async fn an_image_two_signed_indexes_list_is_still_pulled_once_one_of_them_is_deleted() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    let first = release_listing(&signing.registry, APP, &image, "1.0");
    let second = release_listing(&signing.registry, APP, &image, "1.1");
    signed(&signing, APP, &first).await;
    signed(&signing, APP, &second).await;
    let path = format!("/v2/{APP}/manifests/{first}");
    let deleted = signing.registry.asks("DELETE", &path, INDEX, b"");
    assert_eq!(deleted.status, 202, "{}", deleted.body);

    let answer = pulled(&signing.registry, &image);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

/// Pushes the same image into `repository`, so an index there may list it.
fn image_held_in(registry: &ServedRegistry, repository: &str, image: &str) {
    let pushed = self::image(registry, repository);
    assert_eq!(pushed, image, "the same image is pushed alike");
}
