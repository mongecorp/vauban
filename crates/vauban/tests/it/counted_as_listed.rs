//! What enforcing or changing policy would do is counted over the artefacts the list shows: what
//! is attached to an image counts nowhere on its own.

use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{Action, Caller, PrincipalId, Resource};
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;
use vauban_policy::application::port::{Policies, PreviewDraft};
use vauban_policy::application::{DraftPreview, PreviewCount};
use vauban_policy::infrastructure::postgres::{PostgresPolicies, PostgresPolicyPreviews};

use crate::served_registry::ServedRegistry;

const APP: &str = "team/app";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const IN_TOTO: &str = "application/vnd.in-toto+json";
const SPDX: &str = "application/spdx+json";
const EMPTY: &str = "application/vnd.oci.empty.v1+json";
/// An artifact type nothing reads as a signature, an attestation or an SBOM.
const NOTES: &str = "application/vnd.example.release-notes";

/// Pushes a manifest whose one layer holds `content`, with its `extra` fields, and answers how an
/// index lists it.
fn pushed(registry: &ServedRegistry, media_type: &str, content: &str, extra: Value) -> Value {
    let config = json!({ "architecture": "amd64", "os": "linux", "rootfs": { "type": "layers", "diff_ids": [] } })
        .to_string();
    let mut manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(APP, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": media_type,
            "digest": registry.uploads(APP, content.as_bytes()), "size": content.len(),
        }],
    });
    for (field, value) in extra.as_object().expect("fields") {
        manifest[field] = value.clone();
    }
    let manifest = manifest.to_string();
    json!({ "mediaType": IMAGE, "digest": registry.pushes(APP, IMAGE, &manifest), "size": manifest.len() })
}

/// An in-toto statement about `image`, in a DSSE envelope.
fn envelope_about(image: &Value) -> String {
    let encoded = image["digest"]
        .as_str()
        .and_then(|digest| digest.strip_prefix("sha256:"));
    let statement = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": APP, "digest": { "sha256": encoded } }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {},
    });
    json!({
        "payloadType": IN_TOTO,
        "payload": STANDARD.encode(statement.to_string()),
        "signatures": [{ "sig": "c2lnbmVk" }],
    })
    .to_string()
}

/// A repository that received what `docker build` pushes, an index of an image and of its
/// attestation, then an SBOM of the image; its holder may set policy.
async fn built_once() -> (ServedRegistry, Caller) {
    let registry = ServedRegistry::holding(&[APP]).await;
    let layer = "application/vnd.oci.image.layer.v1.tar";
    let image = pushed(&registry, layer, "no operating system", json!({}));
    let attested = json!({ "artifactType": IN_TOTO, "subject": image });
    let attestation = pushed(&registry, IN_TOTO, &envelope_about(&image), attested);
    let empty = json!({ "mediaType": EMPTY, "digest": registry.uploads(APP, b"{}"), "size": 2 });
    let described = json!({ "artifactType": SPDX, "subject": image, "config": empty });
    pushed(&registry, SPDX, r#"{"spdxVersion":"SPDX-2.3"}"#, described);
    let index =
        json!({ "schemaVersion": 2, "mediaType": INDEX, "manifests": [image, attestation] });
    registry.pushes(APP, INDEX, &index.to_string());
    let caller = a_policy_setter(&registry).await;
    registry.database.all_delivered().await;
    (registry, caller)
}

/// The registry's holder, granted setting the policy of the install and of its repository.
async fn a_policy_setter(registry: &ServedRegistry) -> Caller {
    let pool = registry.database.pool().await;
    let (holder, repository): (Uuid, Uuid) = sqlx::query_as(
        "SELECT principal.id, repository.id FROM principal, repository
          WHERE principal.name = 'holder' AND repository.name = $1",
    )
    .bind(APP)
    .fetch_one(&pool)
    .await
    .expect("the holder and the repository are kept");
    let holder = PrincipalId::from_uuid(holder);
    let grants = PostgresGrants::new(pool);
    for resource in [Resource::install(), Resource::repository(repository)] {
        let grant = Grant::new(holder, Action::SetPolicy, resource)
            .expect("setting the policy can be granted there");
        grants.give(&grant).await.expect("the grant is kept");
    }
    Caller::unscoped(holder)
}

/// What the policy in force, previewed as a draft, counted once `work` has judged every page.
async fn previewed(registry: &ServedRegistry, caller: &Caller) -> PreviewCount {
    let pool = registry.database.pool().await;
    let policies = PostgresPolicies::new(pool.clone());
    let (_, in_force) = policies.current().await.expect("the policy is readable");
    let previews = DraftPreview {
        authorisation: LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        advisory_sets: PostgresAdvisorySets::new(pool.clone()),
        policies,
        previews: PostgresPolicyPreviews::new(pool),
    };
    let started = previews
        .start(caller, &in_force.to_text(), OffsetDateTime::now_utc())
        .await
        .expect("the draft is previewed");
    let asked = Instant::now();
    loop {
        let read = previews.read(caller, started.preview.id).await;
        let read = read.expect("the preview is readable");
        let preview = read.expect("the preview is kept").preview;
        if preview.is_complete {
            return preview.counted;
        }
        assert!(asked.elapsed() < Duration::from_secs(30), "never judged");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn the_enforcement_dialog_counts_the_artefacts_the_list_shows() {
    let (registry, _) = built_once().await;

    let listed = registry.reads_signed_in("/api/artefacts").json();
    let dialog = registry
        .reads_signed_in(&format!("/api/repository-enforcement/{APP}"))
        .json();

    assert_eq!(
        (
            listed["artefacts"].as_array().map(Vec::len),
            &dialog["judged"],
            &dialog["refused"],
            &dialog["servedUnevaluated"],
        ),
        (Some(2), &json!(2), &json!(1), &json!(1))
    );
}

#[tokio::test]
async fn a_policy_s_preview_counts_the_artefacts_the_list_shows() {
    let (registry, caller) = built_once().await;

    let counted = previewed(&registry, &caller).await;

    assert_eq!(
        (counted.judged, counted.refused, counted.served_unevaluated),
        (2, 1, 1)
    );
}

/// A repository holding an image, an attestation and a strict SBOM attached to it, and a referrer
/// to it that is neither; its holder may set policy. Answers the image's and that referrer's
/// digests.
async fn with_a_referrer_of_its_own() -> (ServedRegistry, String, String) {
    let registry = ServedRegistry::holding(&[APP]).await;
    let layer = "application/vnd.oci.image.layer.v1.tar";
    let image = pushed(&registry, layer, "no operating system", json!({}));
    let attested = json!({ "artifactType": IN_TOTO, "subject": image });
    pushed(&registry, IN_TOTO, &envelope_about(&image), attested);
    let empty = json!({ "mediaType": EMPTY, "digest": registry.uploads(APP, b"{}"), "size": 2 });
    let described = json!({ "artifactType": SPDX, "subject": image, "config": empty });
    pushed(&registry, SPDX, r#"{"spdxVersion":"SPDX-2.3"}"#, described);
    let noted = json!({ "artifactType": NOTES, "subject": image });
    let notes = pushed(&registry, layer, "what changed", noted);
    a_policy_setter(&registry).await;
    registry.database.all_delivered().await;
    let digest = |manifest: &Value| manifest["digest"].as_str().expect("a digest").to_owned();
    let (image, notes) = (digest(&image), digest(&notes));
    (registry, image, notes)
}

#[tokio::test]
async fn the_list_shows_a_referrer_judged_on_its_own_beside_the_image_it_is_about() {
    let (registry, image, notes) = with_a_referrer_of_its_own().await;

    let listed = registry.reads_signed_in("/api/artefacts").json();

    let mut digests: Vec<_> = listed["artefacts"]
        .as_array()
        .expect("artefacts")
        .iter()
        .map(|artefact| artefact["digest"].as_str().expect("a digest").to_owned())
        .collect();
    digests.sort();
    let mut expected = vec![image, notes];
    expected.sort();
    assert_eq!(digests, expected);
}

#[tokio::test]
async fn the_enforcement_dialog_counts_a_referrer_the_list_shows() {
    let (registry, _, _) = with_a_referrer_of_its_own().await;

    let listed = registry.reads_signed_in("/api/artefacts").json();
    let dialog = registry
        .reads_signed_in(&format!("/api/repository-enforcement/{APP}"))
        .json();

    assert_eq!(
        (
            listed["artefacts"].as_array().map(Vec::len),
            &dialog["judged"]
        ),
        (Some(2), &json!(2))
    );
}
