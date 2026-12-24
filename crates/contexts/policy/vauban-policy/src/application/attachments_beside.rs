use std::sync::Arc;

use uuid::Uuid;
use vauban_policy_contract::{Enforcement, PullDecision, PulledArtefact};
use vauban_storage::contract::Digest;

use super::UnavailablePulls;
use super::port::{Attachment, Attachments};

/// The pull gate, serving an attachment beside its subject that policy refuses as an image.
pub struct AttachmentsBeside<A, E> {
    attachments: A,
    enforcement: E,
    unavailable: Arc<UnavailablePulls>,
}

impl<A, E> AttachmentsBeside<A, E> {
    /// The pulls refused because attachments cannot be read count among `unavailable`.
    pub fn new(attachments: A, enforcement: E, unavailable: Arc<UnavailablePulls>) -> Self {
        Self {
            attachments,
            enforcement,
            unavailable,
        }
    }
}

impl<A: Attachments, E: Enforcement> Enforcement for AttachmentsBeside<A, E> {
    async fn on_pull(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pulled: &impl PulledArtefact,
    ) -> PullDecision {
        let decision = self
            .enforcement
            .on_pull(repository, authority, digest, pulled)
            .await;
        if !matches!(decision, PullDecision::Refuse(_)) {
            return decision;
        }
        match self.attachments.standing(repository, digest).await {
            Ok(Attachment::BesideItsSubject(_)) => PullDecision::Serve,
            Ok(Attachment::NotReadYet) => PullDecision::RefuseUnjudged,
            Ok(Attachment::NotBesideItsSubject) => decision,
            Err(error) => {
                self.unavailable.record(repository, digest, &error);
                PullDecision::RefuseUnavailable
            }
        }
    }
}
