//! The tarball of a version a repository holds, downloaded as far as the caller may read it and
//! policy lets it pass.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::oci::Registry;

use serde_json::json;
use time::macros::datetime;
use vauban_identity_contract::Action;
use vauban_policy_contract::{
    DenialReference, Enforcement, PullDecision, PulledArtefact, Refusal, RefusalKind, Undecided,
};
use vauban_registry::application::{Downloaded, PackageReadingUnavailable};
use vauban_registry::domain::PublishedVersion;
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

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl Enforcement for Deciding {
    async fn on_pull(
        &self,
        _: &str,
        _: uuid::Uuid,
        _: &Digest,
        _: &impl PulledArtefact,
    ) -> PullDecision {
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
        component: Some("pkg:npm/left-pad@1.0.0".to_owned()),
        path: None,
        explanation: None,
    })
}

fn npm_repository() -> String {
    format!("npm/{}", uuid::Uuid::now_v7().simple())
}

/// `left-pad@1.0.0`, its tarball unique to the test.
fn left_pad() -> PublishedVersion {
    PublishedVersion {
        package: "left-pad".to_owned(),
        version: "1.0.0".to_owned(),
        tarball: format!("left-pad {}", uuid::Uuid::now_v7()).into_bytes(),
        integrity: "sha512-of-left-pad".to_owned(),
        metadata: json!({ "name": "left-pad", "version": "1.0.0" }),
        tags: Vec::new(),
    }
}

async fn holding_left_pad() -> (Registry, Vec<u8>) {
    let registry = Registry::declaring_all(&[format!("{};ecosystem=npm", npm_repository())]).await;
    let published = left_pad();
    let tarball = published.tarball.clone();
    registry.published(None, published).await.unwrap();
    (registry, tarball)
}

async fn bytes_of(downloaded: Downloaded) -> Option<Vec<u8>> {
    let Downloaded::Served(mut blob) = downloaded else {
        return None;
    };
    let mut content = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut blob.content, &mut content)
        .await
        .expect("the blob reads");
    Some(content)
}

#[tokio::test]
async fn serves_the_tarball_exactly_as_it_was_published() {
    let (registry, tarball) = holding_left_pad().await;

    let downloaded = registry
        .downloaded(
            None,
            "left-pad",
            "1.0.0",
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert_eq!(bytes_of(downloaded).await, Some(tarball));
}

#[tokio::test]
async fn keeps_no_tarball_of_a_version_never_published() {
    let (registry, _) = holding_left_pad().await;

    let downloaded = registry
        .downloaded(
            None,
            "left-pad",
            "9.9.9",
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert!(matches!(downloaded, Downloaded::NotKept));
}

#[tokio::test]
async fn keeps_no_tarball_for_a_caller_who_may_not_read_the_repository() {
    let name = npm_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=npm")], &[]).await;
    let writer = registry.holder(&[Action::Write], &[&name]).await;
    registry.published(Some(&writer), left_pad()).await.unwrap();
    let stranger = registry.holder(&[], &[]).await;

    let downloaded = registry
        .downloaded(
            Some(&stranger),
            "left-pad",
            "1.0.0",
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert!(matches!(downloaded, Downloaded::NotKept));
}

#[tokio::test]
async fn refuses_a_tarball_policy_refuses_in_a_repository_that_enforces_it() {
    let (registry, _) = holding_left_pad().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .downloaded(None, "left-pad", "1.0.0", Deciding::always(refused()))
        .await;

    assert!(matches!(downloaded, Downloaded::Refused(refusal) if refusal.rule == "no-critical"));
}

#[tokio::test]
async fn leaves_undecided_a_tarball_policy_is_still_judging_in_a_repository_that_enforces_it() {
    let (registry, _) = holding_left_pad().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .downloaded(
            None,
            "left-pad",
            "1.0.0",
            Deciding::always(PullDecision::RefuseUnjudged),
        )
        .await;

    assert!(matches!(
        downloaded,
        Downloaded::Undecided(Undecided::BeingEvaluated)
    ));
}

#[tokio::test]
async fn leaves_undecided_a_tarball_policy_cannot_be_asked_about_in_a_repository_that_enforces_it()
{
    let (registry, _) = holding_left_pad().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .downloaded(
            None,
            "left-pad",
            "1.0.0",
            Deciding::always(PullDecision::RefuseUnavailable),
        )
        .await;

    assert!(matches!(
        downloaded,
        Downloaded::Undecided(Undecided::PolicyUnavailable)
    ));
}

#[tokio::test]
async fn leaves_undecided_a_tarball_whose_composition_is_not_recorded_yet_in_a_repository_that_enforces_it()
 {
    let (registry, _) = holding_left_pad().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .downloaded(
            None,
            "left-pad",
            "1.0.0",
            Deciding::always(PullDecision::RefuseCompositionNotRecorded),
        )
        .await;

    assert!(matches!(
        downloaded,
        Downloaded::Undecided(Undecided::BeingEvaluated)
    ));
}

#[tokio::test]
async fn asks_no_policy_of_a_repository_that_does_not_enforce_it() {
    let (registry, tarball) = holding_left_pad().await;
    let policy = Deciding::always(refused());

    let downloaded = registry
        .downloaded(None, "left-pad", "1.0.0", policy.clone())
        .await;

    assert_eq!(
        (bytes_of(downloaded).await, policy.asked()),
        (Some(tarball), 0)
    );
}

#[tokio::test]
async fn serves_a_tarball_no_verdict_judges_yet() {
    let (registry, tarball) = holding_left_pad().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .downloaded(
            None,
            "left-pad",
            "1.0.0",
            Deciding::always(PullDecision::ServeUnevaluated),
        )
        .await;

    assert_eq!(bytes_of(downloaded).await, Some(tarball));
}

#[tokio::test]
async fn serves_no_tarball_when_authorisation_cannot_answer_as_no_pull_is_served() {
    let (open, _) = holding_left_pad().await;
    let undecided = open.deciding(crate::oci::Readable::Undecidable);

    let downloaded = undecided
        .download(
            None,
            "left-pad",
            "1.0.0",
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert!(matches!(
        downloaded,
        Err(PackageReadingUnavailable::Unavailable(_))
    ));
}

#[tokio::test]
async fn tells_a_head_of_a_tarball_policy_refuses_without_asking_policy() {
    let (registry, tarball) = holding_left_pad().await;
    registry.enforcing_policy().await;
    let policy = Deciding::always(refused());

    let headed = registry
        .headed(None, "left-pad", "1.0.0", policy.clone())
        .await;

    assert_eq!((bytes_of(headed).await, policy.asked()), (Some(tarball), 0));
}

#[tokio::test]
async fn tells_a_head_of_no_tarball_for_a_caller_who_may_not_read_the_repository() {
    let name = npm_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=npm")], &[]).await;
    let writer = registry.holder(&[Action::Write], &[&name]).await;
    registry.published(Some(&writer), left_pad()).await.unwrap();
    let stranger = registry.holder(&[], &[]).await;

    let headed = registry
        .headed(
            Some(&stranger),
            "left-pad",
            "1.0.0",
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert!(matches!(headed, Downloaded::NotKept));
}

fn tarball_digest(tarball: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    let hex: String = Sha256::digest(tarball)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// The refused pulls `registry` accounted for so far.
fn refused_pulls(registry: &Registry) -> Vec<crate::oci::Accounted> {
    registry
        .accounted()
        .into_iter()
        .filter(|accounted| matches!(accounted, crate::oci::Accounted::PullRefused { .. }))
        .collect()
}

#[tokio::test]
async fn accounts_for_a_tarball_policy_refuses_naming_its_refusal() {
    let (registry, tarball) = holding_left_pad().await;
    registry.enforcing_policy().await;

    registry
        .downloaded(None, "left-pad", "1.0.0", Deciding::always(refused()))
        .await;

    assert_eq!(
        refused_pulls(&registry),
        [crate::oci::Accounted::PullRefused {
            repository: registry.name.clone(),
            digest: tarball_digest(&tarball),
            refusal: "dn_0000".to_owned(),
        }]
    );
}

#[tokio::test]
async fn accounts_for_no_refusal_on_a_head_of_a_tarball_policy_refuses() {
    let (registry, _) = holding_left_pad().await;
    registry.enforcing_policy().await;

    registry
        .headed(None, "left-pad", "1.0.0", Deciding::always(refused()))
        .await;

    assert_eq!(refused_pulls(&registry), []);
}
