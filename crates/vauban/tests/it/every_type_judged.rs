//! In a repository that enforces policy, the signature, provenance and age rules judge every type of
//! artefact: a Helm chart or any other OCI artefact as an image. An image index is judged image by
//! image, and an SBOM pushed as a referrer of an image is served beside it.

use std::time::{Duration, Instant};

use serde_json::json;
use time::OffsetDateTime;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::served_registry::{Answer, ServedRegistry};

const CHARTS: &str = "team/charts";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const HELM_CONFIG: &str = "application/vnd.cncf.helm.config.v1+json";
const HELM_CHART: &str = "application/vnd.cncf.helm.chart.content.v1.tar+gzip";
const CYCLONEDX: &str = "application/vnd.cyclonedx+json";

/// The registry, its one repository enforcing policy.
async fn enforcing() -> ServedRegistry {
    let registry = ServedRegistry::holding(&[CHARTS]).await;
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true")
        .execute(&registry.database.pool().await)
        .await
        .expect("the repository enforces policy");
    registry
}

async fn in_force(registry: &ServedRegistry, rule: Rule) {
    let policies = PostgresPolicies::new(registry.database.pool().await);
    let (version, _) = policies.current().await.expect("a policy is in force");
    let policy = Policy::new(vec![AuthoredRule {
        id: "the-rule".to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule,
    }])
    .expect("one rule");
    policies
        .supersede(version, &policy)
        .await
        .expect("the policy is in force");
}

/// A manifest of one layer of `layer_type`, under a config of `config_type`, and its `extra` fields.
fn manifest_of(
    registry: &ServedRegistry,
    config_type: &str,
    config: &[u8],
    layer_type: &str,
    layer: &[u8],
    extra: serde_json::Value,
) -> String {
    let mut manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": { "mediaType": config_type, "digest": registry.uploads(CHARTS, config), "size": config.len() },
        "layers": [{ "mediaType": layer_type, "digest": registry.uploads(CHARTS, layer), "size": layer.len() }],
    });
    for (field, value) in extra.as_object().expect("fields") {
        manifest[field] = value.clone();
    }
    manifest.to_string()
}

/// An unsigned chart, as `helm push` stores it.
fn chart(registry: &ServedRegistry) -> String {
    let manifest = manifest_of(
        registry,
        HELM_CONFIG,
        br#"{"name":"app","version":"1.0.0","apiVersion":"v2"}"#,
        HELM_CHART,
        b"\x1f\x8b a chart",
        json!({}),
    );
    registry.pushes(CHARTS, IMAGE, &manifest)
}

/// An unsigned image of one empty layer.
fn image(registry: &ServedRegistry) -> String {
    let empty = tar::Builder::new(Vec::new()).into_inner().expect("a layer");
    let manifest = manifest_of(
        registry,
        "application/vnd.oci.image.config.v1+json",
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#,
        "application/vnd.oci.image.layer.v1.tar",
        &empty,
        json!({}),
    );
    registry.pushes(CHARTS, IMAGE, &manifest)
}

/// What pulling `digest` of `media_type` is answered once it is evaluated.
fn pulled(registry: &ServedRegistry, digest: &str, media_type: &str) -> Answer {
    let asked = Instant::now();
    loop {
        let path = format!("/v2/{CHARTS}/manifests/{digest}");
        let answer = registry.asks("GET", &path, media_type, b"");
        if answer.status != 503 || asked.elapsed() > Duration::from_secs(20) {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The verdict a pull of `digest` would meet, as the lookup answers it.
fn looked_up(registry: &ServedRegistry, digest: &str) -> serde_json::Value {
    let address = format!("/api/verdict?repository={CHARTS}&reference={digest}");
    let answer = registry.asks("GET", &address, "application/json", b"");
    assert_eq!(answer.status, 200, "{}", answer.body);
    serde_json::from_str(&answer.body).expect("a verdict")
}

#[tokio::test]
async fn an_unsigned_chart_is_refused_where_a_signature_is_required() {
    let registry = enforcing().await;
    in_force(&registry, Rule::SignatureRequired).await;

    let chart = chart(&registry);

    assert_eq!(pulled(&registry, &chart, IMAGE).status, 403);
}

#[tokio::test]
async fn an_artefact_of_any_other_type_is_refused_where_a_signature_is_required() {
    let registry = enforcing().await;
    in_force(&registry, Rule::SignatureRequired).await;
    let manifest = manifest_of(
        &registry,
        "application/vnd.example.artefact.config+json",
        b"{}",
        "application/vnd.example.artefact.layer",
        b"an artefact",
        json!({}),
    );

    let artefact = registry.pushes(CHARTS, IMAGE, &manifest);

    assert_eq!(pulled(&registry, &artefact, IMAGE).status, 403);
}

#[tokio::test]
async fn a_chart_older_than_the_age_rule_allows_is_refused() {
    let registry = enforcing().await;
    in_force(
        &registry,
        Rule::ArtefactStaleness {
            maximum_age_days: 0,
        },
    )
    .await;
    let chart = chart(&registry);
    tokio::time::sleep(Duration::from_millis(1100)).await;

    assert_eq!(pulled(&registry, &chart, IMAGE).status, 403);
}

#[tokio::test]
async fn a_chart_no_rule_refuses_is_served_with_its_composition_unknown() {
    let registry = enforcing().await;
    in_force(
        &registry,
        Rule::CompositionQuality {
            refuses_partial: true,
            accepts_signed_supply: false,
        },
    )
    .await;
    let chart = chart(&registry);

    let answer = pulled(&registry, &chart, IMAGE);

    assert_eq!(
        (answer.status, &looked_up(&registry, &chart)["verdict"]),
        (200, &json!("unevaluable"))
    );
}

#[tokio::test]
async fn a_chart_is_refused_under_the_default_policy_saying_what_clears_it() {
    let registry = enforcing().await;
    let chart = chart(&registry);

    let answer = pulled(&registry, &chart, IMAGE);

    assert_eq!(
        (answer.status, answer.body.contains("known-components")),
        (403, true),
        "{}",
        answer.body
    );
    assert!(answer.body.contains("An SBOM of it"), "{}", answer.body);
}

#[tokio::test]
async fn an_attachment_whose_subject_is_not_held_is_refused_under_the_default_policy() {
    let registry = enforcing().await;
    let elsewhere = format!("sha256:{}", "ab".repeat(32));
    let document = json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [] });
    let manifest = manifest_of(
        &registry,
        "application/vnd.oci.empty.v1+json",
        b"{}",
        CYCLONEDX,
        document.to_string().as_bytes(),
        json!({ "artifactType": CYCLONEDX, "subject": { "mediaType": IMAGE, "digest": elsewhere, "size": 1 } }),
    );

    let alone = registry.pushes(CHARTS, IMAGE, &manifest);

    assert_eq!(pulled(&registry, &alone, IMAGE).status, 403);
}

#[tokio::test]
async fn an_sbom_pushed_as_a_referrer_of_a_chart_is_served_under_the_default_policy() {
    let registry = enforcing().await;
    let chart = chart(&registry);
    let document = json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [] });
    let manifest = manifest_of(
        &registry,
        "application/vnd.oci.empty.v1+json",
        b"{}",
        CYCLONEDX,
        document.to_string().as_bytes(),
        json!({ "artifactType": CYCLONEDX, "subject": { "mediaType": IMAGE, "digest": chart, "size": 1 } }),
    );

    let sbom = registry.pushes(CHARTS, IMAGE, &manifest);

    assert_eq!(pulled(&registry, &sbom, IMAGE).status, 200);
}

/// An index listing `artefact` alone, as for one platform.
fn index_of(registry: &ServedRegistry, artefact: &str) -> String {
    let index = json!({
        "schemaVersion": 2, "mediaType": INDEX,
        "manifests": [{ "mediaType": IMAGE, "digest": artefact, "size": 1,
                        "platform": { "architecture": "amd64", "os": "linux" } }],
    });
    registry.pushes(CHARTS, INDEX, &index.to_string())
}

#[tokio::test]
async fn an_index_of_an_image_is_served_where_components_must_be_known() {
    let registry = enforcing().await;
    in_force(&registry, Rule::ComponentsKnown).await;
    let image = image(&registry);

    let index = index_of(&registry, &image);

    assert_eq!(pulled(&registry, &index, INDEX).status, 200);
}

#[tokio::test]
async fn a_chart_an_index_lists_is_refused_where_components_must_be_known() {
    let registry = enforcing().await;
    in_force(&registry, Rule::ComponentsKnown).await;
    let chart = chart(&registry);

    index_of(&registry, &chart);

    assert_eq!(pulled(&registry, &chart, IMAGE).status, 403);
}

#[tokio::test]
async fn an_image_index_is_served_where_a_signature_is_required() {
    let registry = enforcing().await;
    let image = image(&registry);
    in_force(&registry, Rule::SignatureRequired).await;
    let index = json!({
        "schemaVersion": 2, "mediaType": INDEX,
        "manifests": [{ "mediaType": IMAGE, "digest": image, "size": 1,
                        "platform": { "architecture": "amd64", "os": "linux" } }],
    })
    .to_string();

    let index = registry.pushes(CHARTS, INDEX, &index);

    assert_eq!(pulled(&registry, &index, INDEX).status, 200);
}

#[tokio::test]
async fn an_sbom_pushed_as_a_referrer_of_an_image_is_served_where_a_signature_is_required() {
    let registry = enforcing().await;
    let image = image(&registry);
    in_force(&registry, Rule::SignatureRequired).await;
    let document = json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [] });
    let manifest = manifest_of(
        &registry,
        "application/vnd.oci.empty.v1+json",
        b"{}",
        CYCLONEDX,
        document.to_string().as_bytes(),
        json!({ "artifactType": CYCLONEDX, "subject": { "mediaType": IMAGE, "digest": image, "size": 1 } }),
    );

    let sbom = registry.pushes(CHARTS, IMAGE, &manifest);

    assert_eq!(pulled(&registry, &sbom, IMAGE).status, 200);
}

/// An image of one layer that declares itself an SBOM pushed as a referrer of `subject`.
fn an_image_declared_an_sbom_of(registry: &ServedRegistry, subject: &str) -> String {
    let empty = tar::Builder::new(Vec::new()).into_inner().expect("a layer");
    let manifest = manifest_of(
        registry,
        "application/vnd.oci.image.config.v1+json",
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#,
        "application/vnd.oci.image.layer.v1.tar",
        &empty,
        json!({ "artifactType": CYCLONEDX, "subject": { "mediaType": IMAGE, "digest": subject, "size": 1 } }),
    );
    registry.pushes(CHARTS, IMAGE, &manifest)
}

#[tokio::test]
async fn an_image_declared_an_sbom_referrer_is_refused_where_a_signature_is_required() {
    let registry = enforcing().await;
    let image = image(&registry);
    in_force(&registry, Rule::SignatureRequired).await;

    let declared = an_image_declared_an_sbom_of(&registry, &image);

    assert_eq!(pulled(&registry, &declared, IMAGE).status, 403);
}

#[tokio::test]
async fn an_image_declared_an_sbom_referrer_is_judged_on_its_composition() {
    let registry = enforcing().await;
    let image = image(&registry);
    in_force(
        &registry,
        Rule::CompositionQuality {
            refuses_partial: true,
            accepts_signed_supply: false,
        },
    )
    .await;

    let declared = an_image_declared_an_sbom_of(&registry, &image);

    assert_eq!(pulled(&registry, &declared, IMAGE).status, 403);
}

#[tokio::test]
async fn a_chart_declared_an_sbom_referrer_is_refused_where_a_signature_is_required() {
    let registry = enforcing().await;
    let image = image(&registry);
    in_force(&registry, Rule::SignatureRequired).await;
    let manifest = manifest_of(
        &registry,
        HELM_CONFIG,
        br#"{"name":"app","version":"1.0.0","apiVersion":"v2"}"#,
        HELM_CHART,
        b"\x1f\x8b a chart",
        json!({ "artifactType": CYCLONEDX, "subject": { "mediaType": IMAGE, "digest": image, "size": 1 } }),
    );

    let declared = registry.pushes(CHARTS, IMAGE, &manifest);

    assert_eq!(pulled(&registry, &declared, IMAGE).status, 403);
}

#[tokio::test]
async fn an_sbom_referrer_holding_a_layer_of_another_type_is_refused_where_a_signature_is_required()
{
    let registry = enforcing().await;
    let image = image(&registry);
    in_force(&registry, Rule::SignatureRequired).await;
    let document =
        json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [] }).to_string();
    let config = b"{}";
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE, "artifactType": CYCLONEDX,
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": registry.uploads(CHARTS, config), "size": config.len() },
        "layers": [
            { "mediaType": CYCLONEDX, "digest": registry.uploads(CHARTS, document.as_bytes()), "size": document.len() },
            { "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": registry.uploads(CHARTS, b"anything"), "size": 8 },
        ],
        "subject": { "mediaType": IMAGE, "digest": image, "size": 1 },
    })
    .to_string();

    let declared = registry.pushes(CHARTS, IMAGE, &manifest);

    assert_eq!(pulled(&registry, &declared, IMAGE).status, 403);
}

#[tokio::test]
async fn an_sbom_layer_that_holds_no_sbom_is_refused_where_a_signature_is_required() {
    let registry = enforcing().await;
    let image = image(&registry);
    in_force(&registry, Rule::SignatureRequired).await;
    let manifest = manifest_of(
        &registry,
        "application/vnd.oci.empty.v1+json",
        b"{}",
        CYCLONEDX,
        b"not an SBOM at all",
        json!({ "artifactType": CYCLONEDX, "subject": { "mediaType": IMAGE, "digest": image, "size": 1 } }),
    );

    let declared = registry.pushes(CHARTS, IMAGE, &manifest);

    assert_eq!(pulled(&registry, &declared, IMAGE).status, 403);
}
