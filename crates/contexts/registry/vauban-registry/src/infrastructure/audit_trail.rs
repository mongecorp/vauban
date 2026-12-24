//! The registry's audit trail, kept in the audit record through the identity contract.

use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, Caller, DecisionReference, PrincipalId,
    Resource,
};
use vauban_policy_contract::DenialReference;
use vauban_storage::contract::Digest;

use crate::application::port::AuditTrail;
use crate::domain::{Repository, RepositoryName, TagName, Upstream};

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
        let event = AuditEvent {
            code,
            artefact: artefact.cloned(),
            principal: None,
            waiver: None,
            token,
            package: None,
            tag: None,
            version: None,
        };
        self.record(actor, action, repository, event).await;
    }

    /// Accounts for `actor`'s write to `repository` that names a package or a tag.
    async fn account_named(&self, actor: &Caller, repository: &Repository, event: AuditEvent) {
        self.record(actor.principal(), Action::Write, repository, event)
            .await;
    }

    async fn record(
        &self,
        actor: PrincipalId,
        action: Action,
        repository: &Repository,
        event: AuditEvent,
    ) {
        let code = event.code;
        let resource = Resource::repository(repository.authority().as_uuid());
        let decision = match self.authorisation.check(actor, action, resource).await {
            Ok(decision) => decision,
            Err(error) => {
                tracing::error!(%error, code = code.code(), "an event could not be audited");
                return;
            }
        };
        if let Err(error) = self.audit.record(&decision, event).await {
            tracing::error!(%error, code = code.code(), "an event could not be audited");
        }
    }
}

/// An event `actor` caused about `package` at `version`, whose tarball is `tarball`.
fn of_version(
    actor: &Caller,
    code: AuditCode,
    package: &str,
    version: &str,
    tarball: &Digest,
) -> AuditEvent {
    AuditEvent {
        version: Some(version.to_owned()),
        ..named(actor, code, tarball, Some(package), None)
    }
}

/// An event `actor` caused about `tarball`, naming what the ecosystem calls it.
fn named(
    actor: &Caller,
    code: AuditCode,
    tarball: &Digest,
    package: Option<&str>,
    tag: Option<&str>,
) -> AuditEvent {
    AuditEvent {
        code,
        artefact: Some(tarball.clone()),
        principal: None,
        waiver: None,
        token: actor.token(),
        package: package.map(str::to_owned),
        tag: tag.map(str::to_owned),
        version: None,
    }
}

impl<Z: Authorisation, A: Audit> AuditTrail for AuditedTrail<Z, A> {
    async fn package_republish_refused(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tarball: &Digest,
    ) {
        let event = named(
            actor,
            AuditCode::PackageRepublishRefused,
            tarball,
            Some(package),
            None,
        );
        self.account_named(actor, repository, event).await;
    }

    async fn package_tag_set(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tag: &str,
        tarball: &Digest,
    ) {
        let event = named(
            actor,
            AuditCode::PackageTagSet,
            tarball,
            Some(package),
            Some(tag),
        );
        self.account_named(actor, repository, event).await;
    }

    async fn package_tag_removed(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tag: &str,
        tarball: &Digest,
    ) {
        let event = named(
            actor,
            AuditCode::PackageTagRemoved,
            tarball,
            Some(package),
            Some(tag),
        );
        self.account_named(actor, repository, event).await;
    }

    async fn package_deprecated(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        version: &str,
        tarball: &Digest,
    ) {
        let event = of_version(
            actor,
            AuditCode::PackageDeprecated,
            package,
            version,
            tarball,
        );
        self.account_named(actor, repository, event).await;
    }

    async fn package_undeprecated(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        version: &str,
        tarball: &Digest,
    ) {
        let event = of_version(
            actor,
            AuditCode::PackageUndeprecated,
            package,
            version,
            tarball,
        );
        self.account_named(actor, repository, event).await;
    }

    async fn tag_move_refused(
        &self,
        actor: &Caller,
        repository: &Repository,
        digest: &Digest,
        tag: &str,
    ) {
        let event = named(actor, AuditCode::TagMoveRefused, digest, None, Some(tag));
        self.account_named(actor, repository, event).await;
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

    async fn tag_followed_upstream(&self, repository: &Repository, _: &TagName, digest: &Digest) {
        self.account(
            PrincipalId::SYSTEM,
            None,
            Action::Write,
            repository,
            AuditCode::TagFollowedUpstream,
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

    async fn pull_refused(
        &self,
        reader: &Caller,
        repository: &Repository,
        digest: &Digest,
        refusal: &DenialReference,
    ) -> bool {
        let code = AuditCode::PullRefused;
        let resource = Resource::repository(repository.authority().as_uuid());
        let read = self
            .authorisation
            .check(reader.principal(), Action::Read, resource)
            .await;
        let read = match read {
            Ok(read) => read,
            Err(error) => {
                tracing::error!(%error, code = code.code(), "an event could not be audited");
                return false;
            }
        };
        let refused = read.refused_by(DecisionReference::new(refusal.as_str().to_owned()));
        let event = AuditEvent {
            code,
            artefact: Some(digest.clone()),
            principal: None,
            waiver: None,
            token: reader.token(),
            package: None,
            tag: None,
            version: None,
        };
        match self.audit.record(&refused, event).await {
            Ok(()) => true,
            Err(error) => {
                tracing::error!(%error, code = code.code(), "an event could not be audited");
                false
            }
        }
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

    async fn declared_itself(&self, repository: &Repository) {
        self.account(
            PrincipalId::SYSTEM,
            None,
            Action::SetPolicy,
            repository,
            AuditCode::RepositoryDeclaredItself,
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
