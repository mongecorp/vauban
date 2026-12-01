//! The registry's audit trail, kept in the audit record through the identity contract.

use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, PrincipalId, Resource,
};
use vauban_storage::contract::Digest;

use crate::application::port::AuditTrail;
use crate::domain::Repository;

/// Accounts for each event against the decision that let the anonymous principal write.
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
    async fn account(&self, repository: &Repository, code: AuditCode, digest: &Digest) {
        let resource = Resource::repository(repository.id().as_uuid());
        let decision = match self
            .authorisation
            .check(PrincipalId::ANONYMOUS, Action::Write, resource)
            .await
        {
            Ok(decision) => decision,
            Err(error) => {
                tracing::error!(%error, code = code.code(), "an event could not be audited");
                return;
            }
        };
        let event = AuditEvent {
            code,
            artefact: Some(digest.clone()),
        };
        if let Err(error) = self.audit.record(&decision, event).await {
            tracing::error!(%error, code = code.code(), "an event could not be audited");
        }
    }
}

impl<Z: Authorisation, A: Audit> AuditTrail for AuditedTrail<Z, A> {
    async fn tag_move_refused(&self, repository: &Repository, digest: &Digest) {
        self.account(repository, AuditCode::TagMoveRefused, digest)
            .await;
    }

    async fn manifest_deleted(&self, repository: &Repository, digest: &Digest) {
        self.account(repository, AuditCode::ManifestDeleted, digest)
            .await;
    }
}
