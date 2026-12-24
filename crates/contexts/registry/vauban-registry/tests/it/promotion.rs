//! Promotion: an artefact enters another repository only when policy, judging it for that
//! repository, lets it, and no bytes move.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{Accounted, AskedGate, OCI_INDEX, OCI_MANIFEST, Registry};
use vauban_identity_contract::Action;
use vauban_policy_contract::{
    DenialReference, PromotionDecision, Refusal, RefusalKind, Unevaluable,
};

async fn source_and_target(target_rules: &str) -> (Registry, String) {
    let id = uuid::Uuid::now_v7().simple();
    let source = format!("built/{id}");
    let target = format!("releases/{id}");
    let registry = Registry::declaring_all(&[source, format!("{target}{target_rules}")]).await;
    (registry, target)
}

fn refusal() -> Refusal {
    Refusal {
        kind: RefusalKind::NonCompliant,
        reference: DenialReference::new("dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6".to_owned()),
        rule: "no-critical".to_owned(),
        rule_author: "alice".to_owned(),
        rule_author_name: Some("alice".to_owned()),
        rule_modified_at: time::macros::datetime!(2026-12-01 09:00 UTC),
        advisory: Some("CVE-2026-1234".to_owned()),
        component: Some("pkg:deb/debian/openssl@3.0.9-1".to_owned()),
        path: Some("/var/lib/dpkg/status".to_owned()),
        explanation: None,
    }
}

/// The refusal, its rule's author named by policy as `name`, or not named.
fn named(name: Option<&str>) -> Refusal {
    Refusal {
        rule_author: "01a263f8-4343-7407-b44e-3b6f6a39c127".to_owned(),
        rule_author_name: name.map(str::to_owned),
        ..refusal()
    }
}

#[tokio::test]
async fn names_who_set_the_rule_that_refuses_a_promotion() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Refuse(named(Some(
        "dana",
    )))));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(response.json()["ruleAuthorName"], "dana");
}

#[tokio::test]
async fn names_no_one_when_policy_names_no_one_for_the_rule_s_author() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Refuse(named(None))));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(response.json().get("ruleAuthorName"), None);
}

#[tokio::test]
async fn promotes_a_compliant_artefact_into_the_target_under_its_tag() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (manifest, digest) = registry.pushed_manifest("1.0").await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(response.status, StatusCode::CREATED);
    let served = registry.manifest_in(&target, "1.0").await;
    assert_eq!(served.body, manifest);
}

#[tokio::test]
async fn a_promotion_links_to_the_artefact_in_its_target() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(
        response.json()["links"]["manifest"],
        serde_json::json!({ "method": "GET", "href": format!("/v2/{target}/manifests/{digest}") })
    );
}

#[tokio::test]
async fn judges_the_artefact_for_the_target_under_the_target_s_authority() {
    let (registry, target) = source_and_target("").await;
    let gate = AskedGate::deciding(PromotionDecision::Promote);
    let registry = registry.promoting(gate.clone());
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let authority = registry.kept(&target).await.expect("declared").authority();

    registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(gate.asked(), vec![(target, authority.as_uuid(), digest)]);
}

#[tokio::test]
async fn refuses_to_promote_a_non_compliant_artefact_with_the_denial() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Refuse(refusal())));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);
    assert_eq!(
        response.header("content-type"),
        Some("application/problem+json")
    );
    let problem = response.json();
    assert_eq!(problem["type"], "urn:vauban:problem:promotion-refused");
    assert_eq!(problem["rule"], "no-critical");
    assert_eq!(problem["advisory"], "CVE-2026-1234");
    assert_eq!(
        problem["links"]["denial"]["href"],
        "/api/denials/dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6"
    );
}

#[tokio::test]
async fn a_refused_artefact_does_not_enter_the_target() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Refuse(refusal())));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(
        registry.manifest_in(&target, &digest).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn refuses_to_promote_an_artefact_that_cannot_be_judged_naming_why() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::RefuseUnevaluable(
        Unevaluable::CompositionUnknown,
    )));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(response.status, StatusCode::FORBIDDEN);
    let problem = response.json();
    assert_eq!(problem["type"], "urn:vauban:problem:promotion-unevaluable");
    assert_eq!(problem["reason"], "composition-unknown");
}

#[tokio::test]
async fn refuses_to_promote_while_policy_cannot_be_asked_telling_an_outage_from_a_refusal() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::RefuseUnavailable));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        registry.manifest_in(&target, &digest).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn accounts_for_a_promotion_in_the_target() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    registry.promote(&target, &digest, "1.0", None).await;

    assert!(registry.accounted().contains(&Accounted::Promoted {
        repository: target,
        digest,
    }));
}

#[tokio::test]
async fn accounts_for_a_refused_promotion_in_the_target() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Refuse(refusal())));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    registry.promote(&target, &digest, "1.0", None).await;

    assert!(registry.accounted().contains(&Accounted::PromotionRefused {
        repository: target,
        digest,
    }));
}

#[tokio::test]
async fn a_promotion_is_not_a_new_ingest() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(registry.ingested(&digest).await.len(), 1);
}

#[tokio::test]
async fn promoting_an_index_brings_its_platform_manifests_into_the_target() {
    let (registry, target) = source_and_target("").await;
    let gate = AskedGate::deciding(PromotionDecision::Promote);
    let registry = registry.promoting(gate.clone());
    let (amd64, amd64_digest) = registry.pushed_manifest("amd64").await;
    let index = oci::image_index(&[(&amd64, &amd64_digest)]);
    let index_digest = oci::blob_digest(&index);
    let uri = format!("/v2/{}/manifests/latest", registry.name);
    registry
        .send(Method::PUT, &uri, &[("content-type", OCI_INDEX)], index)
        .await;

    let response = registry
        .promote(&target, &index_digest, "latest", None)
        .await;

    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(
        registry.manifest_in(&target, &amd64_digest).await.body,
        amd64
    );
    let judged: Vec<String> = gate.asked().into_iter().map(|(_, _, one)| one).collect();
    assert_eq!(judged, [amd64_digest], "its image is what is judged");
}

#[tokio::test]
async fn refuses_a_tag_an_immutable_target_holds_on_another_artefact() {
    let (registry, target) = source_and_target(";immutable").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    registry.pushed_manifest_into(&target, "1.0").await;
    let (_, digest) = registry.pushed_manifest("1.0").await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(response.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn refuses_to_promote_into_a_retired_repository_saying_so() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, digest) = registry.pushed_manifest("1.0").await;
    registry.retire_repository(&target).await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(response.status, StatusCode::CONFLICT);
    assert_eq!(
        response.json()["type"],
        "urn:vauban:problem:repository-retired"
    );
}

#[tokio::test]
async fn an_artefact_the_source_does_not_hold_is_not_found() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, elsewhere) = registry.pushed_manifest_into(&target, "1.0").await;

    let response = registry.promote(&target, &elsewhere, "2.0", None).await;

    assert_eq!(response.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn one_who_may_not_promote_into_the_target_is_answered_as_if_nothing_were_there() {
    let (registry, target) = source_and_target("").await;
    let gate = AskedGate::deciding(PromotionDecision::Promote);
    let registry = registry.promoting(gate.clone());
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let registry = registry
        .deciding(oci::Readable::Only(Default::default()))
        .promoting(gate.clone());
    let reader = registry
        .holder(&[Action::Read], &[&registry.name, &target])
        .await;

    let response = registry
        .promote(&target, &digest, "1.0", Some(&reader))
        .await;

    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert!(
        gate.asked().is_empty(),
        "policy is not asked for one who may not promote"
    );
}

#[tokio::test]
async fn one_who_may_not_read_the_source_is_answered_as_if_nothing_were_there() {
    let (registry, target) = source_and_target("").await;
    let gate = AskedGate::deciding(PromotionDecision::Promote);
    let registry = registry.promoting(gate.clone());
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let registry = registry
        .deciding(oci::Readable::Only(Default::default()))
        .promoting(gate.clone());
    let promoter = registry.holder(&[Action::Promote], &[&target]).await;

    let response = registry
        .promote(&target, &digest, "1.0", Some(&promoter))
        .await;

    assert_eq!(response.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn one_who_may_read_the_source_and_promote_into_the_target_promotes() {
    let (registry, target) = source_and_target("").await;
    let gate = AskedGate::deciding(PromotionDecision::Promote);
    let registry = registry.promoting(gate.clone());
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let registry = registry
        .deciding(oci::Readable::Only(Default::default()))
        .promoting(gate.clone());
    let source = registry.name.clone();
    let lead = registry.holder(&[Action::Read], &[&source]).await;
    registry.grant(&lead, Action::Promote, &target).await;

    let response = registry.promote(&target, &digest, "1.0", Some(&lead)).await;

    assert_eq!(response.status, StatusCode::CREATED);
}

#[tokio::test]
async fn refuses_to_promote_while_access_cannot_be_decided() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let registry = registry
        .deciding(oci::Readable::Undecidable)
        .promoting(AskedGate::deciding(PromotionDecision::Promote));

    let response = registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn refuses_a_promotion_that_would_take_the_target_past_its_quota() {
    let (registry, target) = source_and_target(";quota=1KiB").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (config, _) = registry.stored_blob(64).await;
    let (layer, _) = registry.stored_blob(2048).await;
    let manifest = oci::image_manifest(&config, &[&layer]);
    let digest = oci::blob_digest(&manifest);
    let uri = format!("/v2/{}/manifests/1.0", registry.name);
    registry
        .send(
            Method::PUT,
            &uri,
            &[("content-type", OCI_MANIFEST)],
            manifest,
        )
        .await;

    let response = registry.promote(&target, &digest, "1.0", None).await;

    assert_eq!(response.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn refuses_a_digest_that_is_not_well_formed() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));

    let response = registry.promote(&target, "sha256:nope", "1.0", None).await;

    assert_eq!(response.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn refuses_a_bearer_token_that_names_nobody() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    let response = registry
        .promote(&target, &digest, "1.0", Some("revoked"))
        .await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.json()["type"], "urn:vauban:problem:token-invalid");
}

#[tokio::test]
async fn tells_a_token_secret_sent_as_the_bearer_to_be_exchanged_at_v2_token_first() {
    let secret = "shaped-like-a-token-secret-and-nothing-more";
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    let response = registry
        .promote(&target, &digest, "1.0", Some(secret))
        .await;

    let problem = response.json();
    let detail = problem["detail"].as_str().unwrap_or_default();
    assert_eq!(
        (
            response.status,
            problem["type"].clone(),
            detail.contains("/v2/token"),
            detail.contains(&secret[..8])
        ),
        (
            StatusCode::UNAUTHORIZED,
            serde_json::json!("urn:vauban:problem:token-not-exchanged"),
            true,
            false
        )
    );
}

#[test]
fn the_api_document_describes_the_promotion_route() {
    let document = vauban_registry::infrastructure::http::openapi();
    assert!(document.paths.paths.contains_key("/api/promotions"));
}

#[tokio::test]
async fn one_signed_in_who_may_read_the_source_and_promote_into_the_target_promotes() {
    let (registry, target) = source_and_target("").await;
    let gate = AskedGate::deciding(PromotionDecision::Promote);
    let registry = registry.promoting(gate.clone());
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let registry = registry
        .deciding(oci::Readable::Only(Default::default()))
        .promoting(gate.clone());
    let source = registry.name.clone();
    let lead = registry.holder(&[Action::Read], &[&source]).await;
    registry.grant(&lead, Action::Promote, &target).await;

    let response = registry
        .promote_in_session(&target, &digest, "1.0", &format!("vauban_session={lead}"))
        .await;

    assert_eq!(response.status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_promotion_in_a_session_is_accounted_to_the_person_signed_in() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, digest) = registry.pushed_manifest("1.0").await;
    let lead = registry.holder(&[Action::Read, Action::Promote], &[]).await;

    registry
        .promote_in_session(&target, &digest, "1.0", &format!("vauban_session={lead}"))
        .await;

    assert_eq!(
        registry.accounted(),
        [Accounted::Promoted {
            repository: target.clone(),
            digest
        }]
    );
    let actors = registry.accounted_actors();
    assert_eq!(actors.len(), 1);
    assert_ne!(
        actors[0].principal(),
        vauban_identity_contract::PrincipalId::ANONYMOUS
    );
}

#[tokio::test]
async fn a_session_that_names_nobody_is_asked_to_sign_in() {
    let (registry, target) = source_and_target("").await;
    let registry = registry.promoting(AskedGate::deciding(PromotionDecision::Promote));
    let (_, digest) = registry.pushed_manifest("1.0").await;

    let response = registry
        .promote_in_session(&target, &digest, "1.0", "vauban_session=gone")
        .await;

    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
}
