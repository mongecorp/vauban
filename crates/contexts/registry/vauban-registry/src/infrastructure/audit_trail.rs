//! The registry's audit trail, kept in the audit record through the identity contract.

use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, Caller, PrincipalId, Resource,
};
use vauban_storage::contract::Digest;

use crate::application::port::AuditTrail;
use crate::domain::Repository;

/// Accounts for each event against the decision that let its actor write: the principal a request
/// acted as, or the system for what `vauban maintain` did.
pub struct AuditedTrail<Z, A> {
    authorisation: Z,
    audit: A,
}

impl<Z, A> AuditedTrail<Z, A> {
    pub fn new(authorisation: Z, audit: A) -> Self {
        Self {
            authorisation,
            audit,
        }
    }
}

impl<Z: Authorisation, A: Audit> AuditedTrail<Z, A> {
    async fn account(
        &self,
        actor: PrincipalId,
        token: Option<uuid::Uuid>,
        action: Action,
        repository: &Repository,
        code: AuditCode,
        digest: &Digest,
    ) {
        let resource = Resource::repository(repository.authority().as_uuid());
        let decision = match self.authorisation.check(actor, action, resource).await {
            Ok(decision) => decision,
            Err(error) => {
                tracing::error!(%error, code = code.code(), "an event could not be audited");
                return;
            }
        };
        let event = AuditEvent {
            code,
            artefact: Some(digest.clone()),
            principal: None,
            waiver: None,
            token,
        };
        if let Err(error) = self.audit.record(&decision, event).await {
            tracing::error!(%error, code = code.code(), "an event could not be audited");
        }
    }
}

impl<Z: Authorisation, A: Audit> AuditTrail for AuditedTrail<Z, A> {
    async fn tag_move_refused(&self, actor: &Caller, repository: &Repository, digest: &Digest) {
        self.account(
            actor.principal(),
            actor.token(),
            Action::Write,
            repository,
            AuditCode::TagMoveRefused,
            digest,
        )
        .await;
    }

    async fn manifest_deleted(&self, actor: &Caller, repository: &Repository, digest: &Digest) {
        self.account(
            actor.principal(),
            actor.token(),
            Action::Write,
            repository,
            AuditCode::ManifestDeleted,
            digest,
        )
        .await;
    }

    async fn manifest_expired(&self, repository: &Repository, digest: &Digest) {
        self.account(
            PrincipalId::SYSTEM,
            None,
            Action::Write,
            repository,
            AuditCode::ManifestExpired,
            digest,
        )
        .await;
    }

    async fn promoted(&self, actor: &Caller, target: &Repository, digest: &Digest) {
        self.account(
            actor.principal(),
            actor.token(),
            Action::Promote,
            target,
            AuditCode::Promoted,
            digest,
        )
        .await;
    }

    async fn promotion_refused(&self, actor: &Caller, target: &Repository, digest: &Digest) {
        self.account(
            actor.principal(),
            actor.token(),
            Action::Promote,
            target,
            AuditCode::PromotionRefused,
            digest,
        )
        .await;
    }
}
