//! Pulls from a repository that enforces policy, judged by the cached verdict.

use crate::oci;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::{Method, StatusCode};
use oci::Registry;
use time::macros::datetime;
use vauban_policy_contract::{DenialReference, Enforcement, PullDecision, Refusal, RefusalKind};
use vauban_storage::contract::Digest;

/// Answers every pull with one decision, and counts how often it was asked.
#[derive(Clone)]
struct Deciding {
    decision: PullDecision,
    asked: Arc<AtomicUsize>,
}

impl Deciding {
    fn always(decision: PullDecision) -> Self {
        Self {
            decision,
            asked: Arc::default(),
        }
    }
}

impl Enforcement for Deciding {
    async fn on_pull(&self, _: &str, _: &Digest) -> PullDecision {
        self.asked.fetch_add(1, Ordering::SeqCst);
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
    })
}

async fn pull(registry: &Registry, method: Method) -> oci::Response {
    let uri = format!("/v2/{}/manifests/v1", registry.name);
    registry.send(method, &uri, &[], Vec::new()).await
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
async fn a_refused_pull_details_the_finding_and_who_set_the_rule() {
    let registry = Registry::start().await;
    registry.pushed_manifest("v1").await;
    let registry = registry.enforced_by(Deciding::always(refused())).await;
    let detail = pull(&registry, Method::GET).await.json()["errors"][0]["detail"].clone();
    assert_eq!(
        detail,
        serde_json::json!({
            "rule": "no-critical",
            "denial": "dn_0000",
            "rule_author": "alice",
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
