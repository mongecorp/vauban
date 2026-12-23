use uuid::Uuid;
use vauban_policy_contract::{Enforcement, PullDecision, PushTime};
use vauban_storage::contract::Digest;

use super::port::{Attachment, Attachments};

/// The pull gate, serving an attachment beside its subject that policy refuses as an image.
pub struct AttachmentsBeside<A, E> {
    attachments: A,
    enforcement: E,
}

impl<A, E> AttachmentsBeside<A, E> {
    pub fn new(attachments: A, enforcement: E) -> Self {
        Self {
            attachments,
            enforcement,
        }
    }

    pub fn enforcement(&self) -> &E {
        &self.enforcement
    }
}

impl<A: Attachments, E: Enforcement> Enforcement for AttachmentsBeside<A, E> {
    async fn on_pull(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed: &impl PushTime,
    ) -> PullDecision {
        let decision = self
            .enforcement
            .on_pull(repository, authority, digest, pushed)
            .await;
        if !matches!(decision, PullDecision::Refuse(_)) {
            return decision;
        }
        match self.attachments.standing(repository, digest).await {
            Ok(Attachment::BesideItsSubject) => PullDecision::Serve,
            Ok(Attachment::NotReadYet) => PullDecision::RefuseUnjudged,
            Ok(Attachment::NotBesideItsSubject) => decision,
            Err(_) => PullDecision::RefuseUnavailable,
        }
    }
}
