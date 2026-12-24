use vauban_identity_contract::Caller;
use vauban_policy_contract::DenialReference;
use vauban_storage::contract::Digest;

use super::port::{AuditTrail, RefusalsMet};
use crate::domain::{Repository, RepositoryName, TagName, Upstream};

/// A trail that accounts for a refused pull the first time its reader meets that refusal, and for
/// everything else as `trail` does.
pub struct OncePerReader<T, F> {
    trail: T,
    met: F,
}

impl<T, F> OncePerReader<T, F> {
    pub fn new(trail: T, met: F) -> Self {
        Self { trail, met }
    }
}

impl<T: AuditTrail, F: RefusalsMet> AuditTrail for OncePerReader<T, F> {
    /// The pull stays refused whatever this does.
    async fn pull_refused(
        &self,
        reader: &Caller,
        repository: &Repository,
        digest: &Digest,
        refusal: &DenialReference,
    ) -> bool {
        match self.met.first_met(reader.principal(), refusal).await {
            Ok(true) => {}
            Ok(false) => return true,
            Err(error) => {
                tracing::error!(%error, refusal = refusal.as_str(), "a refused pull could not be accounted for");
                return false;
            }
        }
        if self
            .trail
            .pull_refused(reader, repository, digest, refusal)
            .await
        {
            return true;
        }
        if let Err(error) = self.met.forget(reader.principal(), refusal).await {
            tracing::error!(%error, refusal = refusal.as_str(), "a refused pull left unaccounted for is not tried again");
        }
        false
    }

    async fn tag_move_refused(
        &self,
        actor: &Caller,
        repository: &Repository,
        digest: &Digest,
        tag: &str,
    ) {
        self.trail
            .tag_move_refused(actor, repository, digest, tag)
            .await
    }

    async fn manifest_deleted(&self, actor: &Caller, repository: &Repository, digest: &Digest) {
        self.trail.manifest_deleted(actor, repository, digest).await
    }

    async fn tag_followed_upstream(&self, repository: &Repository, tag: &TagName, digest: &Digest) {
        self.trail
            .tag_followed_upstream(repository, tag, digest)
            .await
    }

    async fn manifest_expired(&self, repository: &Repository, digest: &Digest) {
        self.trail.manifest_expired(repository, digest).await
    }

    async fn promoted(&self, actor: &Caller, target: &Repository, digest: &Digest) {
        self.trail.promoted(actor, target, digest).await
    }

    async fn promotion_refused(&self, actor: &Caller, target: &Repository, digest: &Digest) {
        self.trail.promotion_refused(actor, target, digest).await
    }

    async fn enforcement_enabled(&self, actor: &Caller, repository: &Repository) {
        self.trail.enforcement_enabled(actor, repository).await
    }

    async fn enforcement_disabled(&self, actor: &Caller, repository: &Repository) {
        self.trail.enforcement_disabled(actor, repository).await
    }

    async fn enforcement_declared(&self, repository: &Repository, is_enforced: bool) {
        self.trail
            .enforcement_declared(repository, is_enforced)
            .await
    }

    async fn declared_itself(&self, repository: &Repository) {
        self.trail.declared_itself(repository).await
    }

    async fn retirement_declared(&self, repository: &Repository, is_retired: bool) {
        self.trail.retirement_declared(repository, is_retired).await
    }

    async fn package_republish_refused(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tarball: &Digest,
    ) {
        self.trail
            .package_republish_refused(actor, repository, package, tarball)
            .await
    }

    async fn package_tag_set(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tag: &str,
        tarball: &Digest,
    ) {
        self.trail
            .package_tag_set(actor, repository, package, tag, tarball)
            .await
    }

    async fn package_tag_removed(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        tag: &str,
        tarball: &Digest,
    ) {
        self.trail
            .package_tag_removed(actor, repository, package, tag, tarball)
            .await
    }

    async fn package_deprecated(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        version: &str,
        tarball: &Digest,
    ) {
        self.trail
            .package_deprecated(actor, repository, package, version, tarball)
            .await
    }

    async fn package_undeprecated(
        &self,
        actor: &Caller,
        repository: &Repository,
        package: &str,
        version: &str,
        tarball: &Digest,
    ) {
        self.trail
            .package_undeprecated(actor, repository, package, version, tarball)
            .await
    }

    async fn upstream_declared(&self, repository: &Repository, upstream: &Upstream) {
        self.trail.upstream_declared(repository, upstream).await
    }

    async fn members_declared(&self, repository: &Repository, members: &[RepositoryName]) {
        self.trail.members_declared(repository, members).await
    }
}
