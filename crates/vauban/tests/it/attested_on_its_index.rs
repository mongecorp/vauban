//! The provenance of a multi-platform image is attached to its index alone: where one is required,
//! each image the index lists is accepted on it when the repository holding both trusts it.

use std::time::{Duration, Instant};

use serde_json::json;
use vauban_policy::domain::Rule;
use vauban_provenance::domain::Signer;

use crate::own_sigstore::{CERTIFIED_FROM, OwnSigstore, slsa_provenance};
use crate::signed_on_its_index::{
    APP, IMAGE, INDEX, OTHER, RequiringWhatIsSigned, app_requiring, image, image_held_in,
    index_listing, promoted, pulled, pulled_once_judged_again, refused_by, stranger,
};

const BUNDLE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
const BUILDER: &str = "https://ci.example/builder";
const ANOTHER_BUILDER: &str = "https://ci.example/another-builder";
const SOURCE: &str = "git+https://git.example/app@refs/heads/main";

/// [`APP`] requiring a provenance by [`BUILDER`] from [`SOURCE`], and trusting `signer`.
async fn app_trusting(signer: Signer) -> RequiringWhatIsSigned {
    let rule = Rule::ProvenanceRequired {
        builder: Some(BUILDER.to_owned()),
        source: Some(SOURCE.to_owned()),
    };
    app_requiring("provenance", rule, signer, None).await
}

/// Attaches to `subject` in `repository` the provenance naming `builder`, as cosign does, and waits
/// for `work` to have verified it.
async fn attested(
    signing: &RequiringWhatIsSigned,
    repository: &str,
    (subject, media_type): (&str, &str),
    builder: &str,
) {
    let statement = slsa_provenance(&subject.parse().expect("a digest"), builder, SOURCE);
    let bundle = signing.sigstore.attested(&statement, CERTIFIED_FROM + 60);
    let registry = &signing.registry;
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE, "artifactType": BUNDLE,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": registry.uploads(repository, b"{}"), "size": 2,
        },
        "layers": [{
            "mediaType": BUNDLE,
            "digest": registry.uploads(repository, &bundle), "size": bundle.len(),
        }],
        "subject": { "mediaType": media_type, "digest": subject, "size": 2 },
    });
    registry.pushes(repository, IMAGE, &manifest.to_string());
    let pool = registry.database.pool().await;
    let asked = Instant::now();
    let mut is_verified = false;
    while !is_verified && asked.elapsed() < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        is_verified = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM provenance_claim
              WHERE artefact_digest = $1 AND builder = $2 AND identity IS NOT NULL)",
        )
        .bind(subject)
        .bind(builder)
        .fetch_one(&pool)
        .await
        .expect("provenance claims are readable");
    }
    assert!(is_verified, "work verified the provenance within 20 s");
}

#[tokio::test]
async fn an_image_its_index_lists_is_pulled_on_the_index_s_provenance() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    let index = index_listing(&signing.registry, APP, &image);
    attested(&signing, APP, (&index, INDEX), BUILDER).await;

    let answer = pulled(&signing.registry, &image);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn an_image_its_index_lists_is_refused_where_the_index_was_built_elsewhere() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    let index = index_listing(&signing.registry, APP, &image);
    attested(&signing, APP, (&index, INDEX), ANOTHER_BUILDER).await;

    let answer = pulled(&signing.registry, &image);

    assert_eq!(
        (answer.status, answer.body.contains(ANOTHER_BUILDER)),
        (403, true),
        "{}",
        answer.body
    );
}

#[tokio::test]
async fn an_image_its_index_lists_is_refused_where_the_index_s_attester_is_not_trusted() {
    let signing = app_trusting(stranger()).await;
    let image = image(&signing.registry, APP);
    let index = index_listing(&signing.registry, APP, &image);
    attested(&signing, APP, (&index, INDEX), BUILDER).await;

    let answer = pulled(&signing.registry, &image);

    assert_eq!(answer.status, 403, "{}", answer.body);
}

#[tokio::test]
async fn an_attested_index_another_repository_holds_counts_for_nothing() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    image_held_in(&signing.registry, OTHER, &image);
    let index = index_listing(&signing.registry, OTHER, &image);
    attested(&signing, OTHER, (&index, INDEX), BUILDER).await;

    let answer = pulled(&signing.registry, &image);

    assert_eq!(answer.status, 403, "{}", answer.body);
}

#[tokio::test]
async fn an_image_built_elsewhere_is_pulled_on_the_provenance_of_an_index_listing_it() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    let index = index_listing(&signing.registry, APP, &image);
    attested(&signing, APP, (&image, IMAGE), ANOTHER_BUILDER).await;
    attested(&signing, APP, (&index, INDEX), BUILDER).await;

    let answer = pulled_once_judged_again(&signing.registry, &image);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn an_image_refused_without_provenance_is_pulled_once_its_index_is_attested() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    let index = index_listing(&signing.registry, APP, &image);
    let refused = pulled(&signing.registry, &image);
    assert_eq!(refused.status, 403, "{}", refused.body);
    attested(&signing, APP, (&index, INDEX), BUILDER).await;

    let answer = pulled_once_judged_again(&signing.registry, &image);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn an_image_pulled_on_its_index_s_provenance_is_refused_once_the_index_is_deleted() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    let index = index_listing(&signing.registry, APP, &image);
    attested(&signing, APP, (&index, INDEX), BUILDER).await;
    let served = pulled(&signing.registry, &image);
    assert_eq!(served.status, 200, "{}", served.body);
    let path = format!("/v2/{APP}/manifests/{index}");
    let deleted = signing.registry.asks("DELETE", &path, INDEX, b"");
    assert_eq!(deleted.status, 202, "{}", deleted.body);

    let answer = pulled(&signing.registry, &image);

    assert_eq!(answer.status, 403, "{}", answer.body);
}

#[tokio::test]
async fn an_image_s_verdict_names_the_index_whose_provenance_it_is_accepted_on() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, APP);
    let index = index_listing(&signing.registry, APP, &image);
    attested(&signing, APP, (&index, INDEX), BUILDER).await;
    let served = pulled(&signing.registry, &image);
    assert_eq!(served.status, 200, "{}", served.body);

    let path = format!("/api/artefacts/{image}/verdicts");
    let answer = signing.registry.reads_signed_in(&path);

    assert_eq!(
        answer.json()["verdicts"][0]["provenanceIndex"],
        json!(index),
        "{}",
        answer.body
    );
}

#[tokio::test]
async fn an_image_promoted_with_its_attested_index_is_pulled() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, OTHER);
    let index = index_listing(&signing.registry, OTHER, &image);
    attested(&signing, OTHER, (&index, INDEX), BUILDER).await;
    let promotion = promoted(&signing.registry, &index);
    assert_eq!(promotion.status, 201, "{}", promotion.body);

    let answer = pulled(&signing.registry, &image);

    assert_eq!(answer.status, 200, "{}", answer.body);
}

#[tokio::test]
async fn an_image_promoted_without_its_attested_index_is_not_promoted() {
    let signing = app_trusting(OwnSigstore::signer()).await;
    let image = image(&signing.registry, OTHER);
    let index = index_listing(&signing.registry, OTHER, &image);
    attested(&signing, OTHER, (&index, INDEX), BUILDER).await;

    let answer = promoted(&signing.registry, &image);

    assert_eq!(
        refused_by(&answer),
        (403, Some("provenance".to_owned())),
        "{}",
        answer.body
    );
}
