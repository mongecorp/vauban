//! The registry's audit trail, kept in the audit record through the identity contract.

use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, Caller, PrincipalId, Resource,
};
use vauban_storage::contract::Digest;

use crate::application::port::AuditTrail;
use crate::domain::{Repository, RepositoryName, Upstream};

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
        artefact: Option<&Digest>,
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
            artefact: artefact.cloned(),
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
    async fn package_republish_refused(
        &self,
        actor: &Caller,
        repository: &Repository,
        tarball: &Digest,
    ) {
        self.account(
            actor.principal(),
            actor.token(),
            Action::Write,
            repository,
            AuditCode::PackageRepublishRefused,
            Some(tarball),
        )
        .await;
    }

    async fn package_tag_set(&self, actor: &Caller, repository: &Repository, tarball: &Digest) {
        self.account(
            actor.principal(),
            actor.token(),
            Action::Write,
            repository,
            AuditCode::PackageTagSet,
            Some(tarball),
        )
        .await;
    }

    async fn package_tag_removed(&self, actor: &Caller, repository: &Repository, tarball: &Digest) {
        self.account(
            actor.principal(),
            actor.token(),
            Action::Write,
            repository,
            AuditCode::PackageTagRemoved,
            Some(tarball),
        )
        .await;
    }

    async fn tag_move_refused(&self, actor: &Caller, repository: &Repository, digest: &Digest) {
        self.account(
            actor.principal(),
            actor.token(),
            Action::Write,
            repository,
            AuditCode::TagMoveRefused,
            Some(digest),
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
            Some(digest),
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
            Some(digest),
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
            Some(digest),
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
            Some(digest),
        )
        .await;
    }

    async fn enforcement_enabled(&self, actor: &Caller, repository: &Repository) {
        self.account(
            actor.principal(),
            actor.token(),
            Action::SetPolicy,
            repository,
            AuditCode::EnforcementEnabled,
            None,
        )
        .await;
    }

    async fn enforcement_disabled(&self, actor: &Caller, repository: &Repository) {
        self.account(
            actor.principal(),
            actor.token(),
            Action::SetPolicy,
            repository,
            AuditCode::EnforcementDisabled,
            None,
        )
        .await;
    }

    async fn enforcement_declared(&self, repository: &Repository, is_enforced: bool) {
        let code = match is_enforced {
            true => AuditCode::EnforcementEnabled,
            false => AuditCode::EnforcementDisabled,
        };
        self.account(
            PrincipalId::SYSTEM,
            None,
            Action::SetPolicy,
            repository,
            code,
            None,
        )
        .await;
    }

    async fn retirement_declared(&self, repository: &Repository, is_retired: bool) {
        let code = match is_retired {
            true => AuditCode::RepositoryRetired,
            false => AuditCode::RepositoryUnretired,
        };
        self.account(
            PrincipalId::SYSTEM,
            None,
            Action::SetPolicy,
            repository,
            code,
            None,
        )
        .await;
    }

    async fn upstream_declared(&self, repository: &Repository, _: &Upstream) {
        self.account(
            PrincipalId::SYSTEM,
            None,
            Action::SetPolicy,
            repository,
            AuditCode::UpstreamChanged,
            None,
        )
        .await;
    }

    async fn members_declared(&self, repository: &Repository, _: &[RepositoryName]) {
        self.account(
            PrincipalId::SYSTEM,
            None,
            Action::SetPolicy,
            repository,
            AuditCode::MembersChanged,
            None,
        )
        .await;
    }
}
