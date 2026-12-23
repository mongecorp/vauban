//! A signature or an attestation, recognised by what it holds, is served beside the image it is
//! about though policy refuses the manifest that carries it as an image.

use std::sync::Arc;

use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy::application::port::{Attachment, Attachments, AttachmentsUnavailable};
use vauban_policy::application::{AttachmentsBeside, UnavailablePulls};
use vauban_policy_contract::{
    DenialReference, Enforcement, PullDecision, PulledArtefact, Refusal, RefusalKind,
};
use vauban_storage::contract::Digest;

const REPOSITORY: &str = "team/app";

fn manifest() -> Digest {
    format!("sha256:{}", "a".repeat(64))
        .parse()
        .expect("a digest")
}

fn refusal() -> Refusal {
    Refusal {
        kind: RefusalKind::NonCompliant,
        reference: DenialReference::new("dn_0123456789abcdef0123456789abcdef".to_owned()),
        rule: "known-composition".to_owned(),
        rule_author: "alice".to_owned(),
        rule_author_name: None,
        rule_modified_at: OffsetDateTime::UNIX_EPOCH,
        advisory: None,
        component: None,
        path: None,
        explanation: None,
    }
}

/// Attachments as they stand for every manifest, or unreadable.
struct Standing(Option<Attachment>);

impl Attachments for Standing {
    async fn standing(&self, _: &str, _: &Digest) -> Result<Attachment, AttachmentsUnavailable> {
        self.0
            .clone()
            .ok_or_else(|| AttachmentsUnavailable("the readings are unreachable".into()))
    }
}

/// Policy deciding every pull alike.
struct Deciding(PullDecision);

impl Enforcement for Deciding {
    async fn on_pull(&self, _: &str, _: Uuid, _: &Digest, _: &impl PulledArtefact) -> PullDecision {
        self.0.clone()
    }
}

fn image() -> Digest {
    format!("sha256:{}", "b".repeat(64))
        .parse()
        .expect("a digest")
}

async fn pulled(attachment: Option<Attachment>) -> PullDecision {
    pulled_where(PullDecision::Refuse(refusal()), attachment).await
}

async fn pulled_where(policy: PullDecision, attachment: Option<Attachment>) -> PullDecision {
    pulled_counting_in(Arc::default(), policy, attachment).await
}

async fn pulled_counting_in(
    unavailable: Arc<UnavailablePulls>,
    policy: PullDecision,
    attachment: Option<Attachment>,
) -> PullDecision {
    AttachmentsBeside::new(Standing(attachment), Deciding(policy), unavailable)
        .on_pull(
            REPOSITORY,
            Uuid::nil(),
            &manifest(),
            &OffsetDateTime::UNIX_EPOCH,
        )
        .await
}

#[tokio::test]
async fn serves_an_attachment_beside_its_subject_that_policy_refuses() {
    assert_eq!(
        pulled(Some(Attachment::BesideItsSubject(image()))).await,
        PullDecision::Serve
    );
}

#[tokio::test]
async fn refuses_as_being_evaluated_an_attachment_not_read_yet() {
    assert_eq!(
        pulled(Some(Attachment::NotReadYet)).await,
        PullDecision::RefuseUnjudged
    );
}

#[tokio::test]
async fn judges_a_manifest_that_is_not_an_attachment_beside_its_subject() {
    assert_eq!(
        pulled(Some(Attachment::NotBesideItsSubject)).await,
        PullDecision::Refuse(refusal())
    );
}

#[tokio::test]
async fn answers_as_policy_does_a_pull_it_does_not_refuse_without_reading_attachments() {
    assert_eq!(
        pulled_where(PullDecision::RefuseCompositionNotRecorded, None).await,
        PullDecision::RefuseCompositionNotRecorded
    );
}

#[tokio::test]
async fn refuses_as_unavailable_when_attachments_cannot_be_read() {
    assert_eq!(pulled(None).await, PullDecision::RefuseUnavailable);
}

#[tokio::test]
async fn a_pull_refused_as_attachments_cannot_be_read_is_counted_as_unavailable_in_its_hour_too() {
    let unavailable = Arc::new(UnavailablePulls::default());
    let refused = PullDecision::Refuse(refusal());

    pulled_counting_in(Arc::clone(&unavailable), refused, None).await;

    let in_its_hour: u64 = unavailable
        .by_hour()
        .held()
        .iter()
        .map(|(_, pulls)| pulls)
        .sum();
    assert_eq!((unavailable.refused(), in_its_hour), (1, 1));
}
