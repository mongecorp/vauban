//! Virtual repositories: one name over an ordered group, local before remote.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{Registry, Served};
use time::macros::datetime;
use vauban_policy_contract::{
    DenialReference, Enforcement, PullDecision, PulledArtefact, Refusal, RefusalKind,
};
use vauban_storage::contract::Digest;

/// A virtual repository over a remote and a local member, the remote declared first.
struct Group {
    registry: Registry,
    upstream: Registry,
    served: Served,
    prefix: String,
    image: String,
}

impl Group {
    async fn start() -> Self {
        let upstream = Registry::start().await;
        let served = upstream.serve().await;
        let image = upstream
            .name
            .strip_prefix("push/")
            .expect("the upstream's repository sits below push/")
            .to_owned();
        let prefix = format!("group{}", uuid::Uuid::now_v7().simple());
        let registry = Registry::declaring_all(&[
            format!("{prefix}/docker=[{prefix}/hub+{prefix}/team]"),
            format!("{prefix}/hub={}/push", served.registry_url()),
            format!("{prefix}/team/{image}"),
        ])
        .await;
        Self {
            registry,
            upstream,
            served,
            prefix,
            image,
        }
    }

    /// The image's name through the virtual repository.
    fn requested(&self) -> String {
        format!("{}/docker/{}", self.prefix, self.image)
    }

    fn local_member(&self) -> String {
        format!("{}/team/{}", self.prefix, self.image)
    }

    async fn pull(&self, reference: &str) -> oci::Response {
        let uri = format!("/v2/{}/manifests/{reference}", self.requested());
        self.registry.send(Method::GET, &uri, &[], Vec::new()).await
    }
}

/// Refuses every pull of the repository it names, and serves every other.
struct RefusingIn(String);

impl Enforcement for RefusingIn {
    async fn on_pull(
        &self,
        repository: &str,
        _: uuid::Uuid,
        _: &Digest,
        _: &impl PulledArtefact,
    ) -> PullDecision {
        if repository != self.0 {
            return PullDecision::Serve;
        }
        PullDecision::Refuse(Refusal {
            kind: RefusalKind::NonCompliant,
            reference: DenialReference::new("dn_0000".to_owned()),
            rule: "no-critical".to_owned(),
            rule_author: "alice".to_owned(),
            rule_author_name: None,
            rule_modified_at: datetime!(2026-12-01 09:00 UTC),
            advisory: None,
            component: None,
            path: None,
            explanation: None,
        })
    }
}

#[tokio::test]
async fn an_internal_image_wins_over_an_upstream_one_of_the_same_name_and_tag() {
    let group = Group::start().await;
    group.upstream.pushed_manifest("1.0").await;
    let (internal, digest) = group
        .registry
        .pushed_manifest_into(&group.local_member(), "1.0")
        .await;
    let requests_before = group.served.requests();
    let response = group.pull("1.0").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.header("docker-content-digest"),
        Some(digest.as_str())
    );
    assert_eq!(response.body, internal);
    assert_eq!(group.served.requests(), requests_before);
}

#[tokio::test]
async fn pulls_through_a_remote_member_what_no_local_member_holds() {
    let group = Group::start().await;
    let (upstream, digest) = group.upstream.pushed_manifest("2.0").await;
    let response = group.pull("2.0").await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.header("docker-content-digest"),
        Some(digest.as_str())
    );
    assert_eq!(response.body, upstream);
}

#[tokio::test]
async fn records_which_member_resolved_every_artefact_it_serves() {
    let group = Group::start().await;
    let (_, internal) = group
        .registry
        .pushed_manifest_into(&group.local_member(), "1.0")
        .await;
    let (_, upstream) = group.upstream.pushed_manifest("2.0").await;
    group.pull("1.0").await;
    group.pull("2.0").await;
    assert_eq!(
        group
            .registry
            .resolutions(&group.requested(), &internal)
            .await,
        [group.local_member()]
    );
    assert_eq!(
        group
            .registry
            .resolutions(&group.requested(), &upstream)
            .await,
        [format!("{}/hub/{}", group.prefix, group.image)]
    );
}

#[tokio::test]
async fn answers_manifest_unknown_when_no_member_holds_it() {
    let group = Group::start().await;
    let response = group.pull("never-pushed").await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.error_code(), Some("MANIFEST_UNKNOWN".to_owned()));
}

#[tokio::test]
async fn serves_the_blobs_of_what_it_resolved() {
    let group = Group::start().await;
    let (layer, _) = group.upstream.stored_blob(512).await;
    group.upstream.pushed_manifest_over(&layer, "3.0").await;
    group.pull("3.0").await;
    let uri = format!("/v2/{}/blobs/{layer}", group.requested());
    let response = group
        .registry
        .send(Method::GET, &uri, &[], Vec::new())
        .await;
    assert_eq!(response.status, StatusCode::OK);
}

#[tokio::test]
async fn refuses_a_push_to_a_virtual_repository() {
    let group = Group::start().await;
    let uri = format!("/v2/{}/blobs/uploads/", group.requested());
    let response = group
        .registry
        .send(Method::POST, &uri, &[], Vec::new())
        .await;
    assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.error_code(), Some("UNSUPPORTED".to_owned()));
}

#[tokio::test]
async fn refuses_a_manifest_the_policy_of_the_member_holding_it_refuses() {
    let group = Group::start().await;
    group
        .registry
        .pushed_manifest_into(&group.local_member(), "1.0")
        .await;
    let member = group.local_member();
    let group = Group {
        registry: group
            .registry
            .enforced_in(&member, RefusingIn(member.clone()))
            .await,
        ..group
    };
    let response = group.pull("1.0").await;
    assert_eq!(
        (response.status, response.error_code()),
        (StatusCode::FORBIDDEN, Some("DENIED".to_owned()))
    );
}
