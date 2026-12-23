//! Pulls from a repository that enforces policy, judged by policy.

use crate::oci;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use oci::Registry;
use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_policy_contract::{
    DenialReference, Enforcement, EvaluationStep, PullDecision, PushTime, Refusal, RefusalKind,
};
use vauban_registry::contract::ArtefactHoldings;
use vauban_storage::contract::Digest;

/// Answers every pull with one decision, and remembers the authority and push time it was given.
#[derive(Clone)]
pub struct Deciding {
    decision: PullDecision,
    asked: Arc<AtomicUsize>,
    given: Arc<Mutex<Option<(Uuid, OffsetDateTime)>>>,
}

impl Deciding {
    pub fn always(decision: PullDecision) -> Self {
        Self {
            decision,
            asked: Arc::default(),
            given: Arc::default(),
        }
    }
}

impl Enforcement for Deciding {
    async fn on_pull(
        &self,
        _: &str,
        authority: Uuid,
        _: &Digest,
        pushed: &impl PushTime,
    ) -> PullDecision {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let pushed_at = pushed
            .pushed_at()
            .await
            .expect("the manifest's push time is read");
        *self.given.lock().expect("no test thread panics") = Some((authority, pushed_at));
        self.decision.clone()
    }
}

fn refused() -> PullDecision {
    PullDecision::Refuse(Refusal {
        kind: RefusalKind::NonCompliant,
        reference: DenialReference::new("dn_0000".to_owned()),
        rule: "no-critical".to_owned(),
        rule_author: "alice".to_owned(),
        rule_author_name: None,
        rule_modified_at: datetime!(2026-12-01 09:00 UTC),
        advisory: Some("CVE-2026-1234".to_owned()),
        component: Some("pkg:deb/debian/openssl@3.0.1".to_owned()),
        path: Some("/var/lib/dpkg/status".to_owned()),
        explanation: None,
    })
}

async fn pull(registry: &Registry, method: Method) -> oci::Response {
    let uri = format!("/v2/{}/manifests/v1", registry.name);
    registry.send(method, &uri, &[], Vec::new()).await
}

#[tokio::test]
async fn a_pull_being_evaluated_is_refused_as_unavailable_with_a_retry() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry
        .enforced_by(Deciding::always(PullDecision::RefuseUnjudged))
        .await;
    let response = pull(&registry, Method::GET).await;
    let message = response.json()["errors"][0]["message"].clone();
    assert_eq!(
        (response.status, response.header("retry-after"), message),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("5"),
            serde_json::json!("the image is being evaluated by policy; retry shortly")
        )
    );
}

#[tokio::test]
async fn a_pull_whose_composition_is_not_recorded_yet_is_refused_as_being_evaluated_saying_so() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry
        .enforced_by(Deciding::always(PullDecision::RefuseCompositionNotRecorded))
        .await;
    let response = pull(&registry, Method::GET).await;
    let message = response.json()["errors"][0]["message"].clone();
    assert_eq!(
        (response.status, response.header("retry-after"), message),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("5"),
            serde_json::json!(
                "Being evaluated: its composition is not recorded yet. Retry shortly."
            )
        )
    );
}

async fn pull_given_up_at(step: EvaluationStep) -> (StatusCode, Option<String>, String) {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry
        .enforced_by(Deciding::always(PullDecision::RefuseGivenUp(step)))
        .await;
    let response = pull(&registry, Method::GET).await;
    let message = response.json()["errors"][0]["message"]
        .as_str()
        .expect("a message")
        .to_owned();
    (
        response.status,
        response.header("retry-after").map(str::to_owned),
        message,
    )
}

#[tokio::test]
async fn a_pull_whose_composition_was_given_up_on_is_refused_with_no_retry_saying_so() {
    assert_eq!(
        pull_given_up_at(EvaluationStep::Composition).await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            None,
            "Could not be evaluated: reading its composition failed. An operator has to act before it can be pulled.".to_owned()
        )
    );
}

#[tokio::test]
async fn a_pull_whose_matching_was_given_up_on_is_refused_with_no_retry_saying_so() {
    assert_eq!(
        pull_given_up_at(EvaluationStep::Matching).await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            None,
            "Could not be evaluated: matching it against the advisories failed. An operator has to act before it can be pulled.".to_owned()
        )
    );
}

#[tokio::test]
async fn a_pull_policy_cannot_be_asked_about_is_refused_as_unavailable_with_a_retry() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry
        .enforced_by(Deciding::always(PullDecision::RefuseUnavailable))
        .await;
    let response = pull(&registry, Method::GET).await;
    let message = response.json()["errors"][0]["message"].clone();
    assert_eq!(
        (response.status, response.header("retry-after"), message),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("30"),
            serde_json::json!("policy cannot be asked right now; retry later")
        )
    );
}

#[tokio::test]
async fn policy_is_asked_with_the_repository_s_authority_and_when_the_manifest_was_pushed() {
    let registry = Registry::start().await;
    let (_, pushed) = registry.pushed_manifest("v1").await;
    let digest: Digest = pushed.parse().expect("a digest");
    let held = registry
        .holdings()
        .held(std::slice::from_ref(&digest))
        .await
        .expect("the holdings are readable")
        .remove(0);
    let deciding = Deciding::always(PullDecision::Serve);
    let registry = registry.enforced_by(deciding.clone()).await;

    pull(&registry, Method::GET).await;

    assert_eq!(
        *deciding.given.lock().expect("no test thread panics"),
        Some((held.authority, held.aged_from))
    );
}

#[tokio::test]
async fn a_pull_refused_by_policy_answers_the_protocol_s_denied() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry.enforced_by(Deciding::always(refused())).await;
    let response = pull(&registry, Method::GET).await;
    assert_eq!(
        (response.status, response.error_code()),
        (StatusCode::FORBIDDEN, Some("DENIED".to_owned()))
    );
}

#[tokio::test]
async fn a_refused_pull_names_the_rule_and_the_denial_in_its_message() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry.enforced_by(Deciding::always(refused())).await;
    let message = pull(&registry, Method::GET).await.json()["errors"][0]["message"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_default();
    assert!(message.contains("no-critical") && message.contains("dn_0000"));
}

#[tokio::test]
async fn a_pull_refused_for_its_signature_tells_why_and_what_clears_it_in_its_message() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let PullDecision::Refuse(refusal) = refused() else {
        unreachable!("refused() refuses");
    };
    let for_its_signature = PullDecision::Refuse(Refusal {
        rule: "signed".to_owned(),
        advisory: None,
        component: None,
        path: None,
        explanation: Some("It is unsigned. That is not a known vulnerability.".into()),
        ..refusal
    });
    let registry = registry
        .enforced_by(Deciding::always(for_its_signature))
        .await;

    let message = pull(&registry, Method::GET).await.json()["errors"][0]["message"].clone();

    assert_eq!(
        message,
        "the pull is refused by policy: rule `signed`, denial dn_0000. It is unsigned. That is not a \
         known vulnerability."
    );
}

#[tokio::test]
async fn a_refused_pull_prints_the_address_of_its_denial_under_the_public_url() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry
        .enforced_addressing_denials(Deciding::always(refused()), "https://vauban.example/")
        .await;
    let error = pull(&registry, Method::GET).await.json()["errors"][0].clone();
    let address = "https://vauban.example/supply/denials/dn_0000";
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|message| message.contains(address))
    );
    assert_eq!(error["detail"]["address"], address);
}

#[tokio::test]
async fn a_refused_pull_details_the_finding_and_the_rule_without_who_set_it() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry.enforced_by(Deciding::always(refused())).await;
    let detail = pull(&registry, Method::GET).await.json()["errors"][0]["detail"].clone();
    assert_eq!(
        detail,
        serde_json::json!({
            "rule": "no-critical",
            "denial": "dn_0000",
            "rule_modified_at": "2026-12-01T09:00:00Z",
            "advisory": "CVE-2026-1234",
            "component": "pkg:deb/debian/openssl@3.0.1",
            "path": "/var/lib/dpkg/status",
        })
    );
}

#[tokio::test]
async fn a_manifest_head_is_answered_so_the_refusal_reaches_the_client_with_its_reason() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry.enforced_by(Deciding::always(refused())).await;
    assert_eq!(pull(&registry, Method::HEAD).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_pull_policy_could_not_judge_is_served() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry
        .enforced_by(Deciding::always(PullDecision::ServeUnevaluated))
        .await;
    assert_eq!(pull(&registry, Method::GET).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_compliant_pull_is_served() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry
        .enforced_by(Deciding::always(PullDecision::Serve))
        .await;
    assert_eq!(pull(&registry, Method::GET).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_repository_that_does_not_enforce_never_asks_policy() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let policy = Deciding::always(refused());
    let registry = registry.answered_by(policy.clone());
    let response = pull(&registry, Method::GET).await;
    assert_eq!(
        (response.status, policy.asked.load(Ordering::SeqCst)),
        (StatusCode::OK, 0)
    );
}

#[tokio::test]
async fn a_pull_below_a_remote_that_enforces_is_judged_as_the_remote_is() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.registry_url())
        .await
        .enforced_by(Deciding::always(refused()))
        .await;
    let response = mirror.manifest_below(&upstream.name, "v1").await;
    assert_eq!(
        (response.status, response.error_code()),
        (StatusCode::FORBIDDEN, Some("DENIED".to_owned()))
    );
}

#[tokio::test]
async fn an_image_kept_below_a_remote_before_it_enforced_is_judged_once_it_does() {
    let upstream = Registry::start().await;
    upstream.pushed_manifest("v1").await;
    let served = upstream.serve().await;
    let mirror = Registry::mirroring(&served.registry_url()).await;
    mirror.manifest_below(&upstream.name, "v1").await;
    let mirror = mirror.enforced_by(Deciding::always(refused())).await;
    let response = mirror.manifest_below(&upstream.name, "v1").await;
    assert_eq!(
        (response.status, response.error_code()),
        (StatusCode::FORBIDDEN, Some("DENIED".to_owned()))
    );
}

/// Serves everything but one artefact, of which it decides this.
struct DecidingOfOne(String, PullDecision);

impl Enforcement for DecidingOfOne {
    async fn on_pull(&self, _: &str, _: Uuid, digest: &Digest, _: &impl PushTime) -> PullDecision {
        match digest.to_string() == self.0 {
            true => self.1.clone(),
            false => PullDecision::Serve,
        }
    }
}

/// What a platform first asked for after its index answers, through a remote whose policy decides
/// this of it.
async fn platform_asked_for_after_its_index(decision: PullDecision) -> StatusCode {
    let origin = Registry::start().await;
    let (manifest, platform) = origin.pushed_manifest("amd64").await;
    let index = oci::image_index(&[(&manifest, &platform)]);
    let uri = format!("/v2/{}/manifests/latest", origin.name);
    let headers = [("content-type", oci::OCI_INDEX)];
    origin.send(Method::PUT, &uri, &headers, index).await;
    let served = origin.serve().await;
    let mirror = Registry::mirroring(&served.repository_url(&origin.name)).await;
    let mirror = mirror
        .enforced_by(DecidingOfOne(platform.clone(), decision))
        .await;
    assert_eq!(mirror.manifest("latest").await.status, StatusCode::OK);

    mirror.manifest(&platform).await.status
}

#[tokio::test]
async fn a_platform_asked_for_after_its_index_is_answered_as_its_own_verdict_allows() {
    assert_eq!(
        (
            platform_asked_for_after_its_index(refused()).await,
            platform_asked_for_after_its_index(PullDecision::RefuseUnjudged).await,
            platform_asked_for_after_its_index(PullDecision::Serve).await,
        ),
        (
            StatusCode::FORBIDDEN,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::OK
        )
    );
}

async fn blob_read(registry: &Registry, digest: &str) -> oci::Response {
    let uri = format!("/v2/{}/blobs/{digest}", registry.name);
    registry.send(Method::GET, &uri, &[], Vec::new()).await
}

#[tokio::test]
async fn a_manifest_policy_refuses_is_refused_when_read_as_a_blob() {
    let registry = Registry::start().await;
    let (_, digest) = registry.pushed_manifest("v1").await;
    let registry = registry.enforced_by(Deciding::always(refused())).await;
    let response = blob_read(&registry, &digest).await;
    assert_eq!(
        (response.status, response.error_code()),
        (StatusCode::FORBIDDEN, Some("DENIED".to_owned()))
    );
}

#[tokio::test]
async fn a_layer_is_read_as_a_blob_without_asking_policy() {
    let registry = Registry::start().await;
    let (layer, _) = registry.stored_blob(512).await;
    registry.pushed_manifest_over(&layer, "v1").await;
    let deciding = Deciding::always(refused());
    let registry = registry.enforced_by(deciding.clone()).await;
    let response = blob_read(&registry, &layer).await;
    assert_eq!(
        (response.status, deciding.asked.load(Ordering::SeqCst)),
        (StatusCode::OK, 0)
    );
}
