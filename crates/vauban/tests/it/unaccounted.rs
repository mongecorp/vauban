//! An audit trail that keeps nothing, for properties that are not about the audit.

use vauban_identity_contract::Caller;
use vauban_policy_contract::DenialReference;
use vauban_registry::application::port::AuditTrail;
use vauban_registry::domain::{Repository, RepositoryName, TagName, Upstream};
use vauban_storage::contract::Digest;

pub struct Unaccounted;

impl AuditTrail for Unaccounted {
    async fn tag_move_refused(&self, _: &Caller, _: &Repository, _: &Digest, _: &str) {}
    async fn package_tag_set(&self, _: &Caller, _: &Repository, _: &str, _: &str, _: &Digest) {}
    async fn package_republish_refused(&self, _: &Caller, _: &Repository, _: &str, _: &Digest) {}
    async fn package_tag_removed(&self, _: &Caller, _: &Repository, _: &str, _: &str, _: &Digest) {}
    async fn package_deprecated(&self, _: &Caller, _: &Repository, _: &str, _: &str, _: &Digest) {}
    async fn package_undeprecated(&self, _: &Caller, _: &Repository, _: &str, _: &str, _: &Digest) {
    }

    async fn manifest_deleted(&self, _: &Caller, _: &Repository, _: &Digest) {}

    async fn tag_followed_upstream(&self, _: &Repository, _: &TagName, _: &Digest) {}

    async fn manifest_expired(&self, _: &Repository, _: &Digest) {}

    async fn promoted(&self, _: &Caller, _: &Repository, _: &Digest) {}

    async fn promotion_refused(&self, _: &Caller, _: &Repository, _: &Digest) {}

    async fn pull_refused(
        &self,
        _: &Caller,
        _: &Repository,
        _: &Digest,
        _: &DenialReference,
    ) -> bool {
        true
    }

    async fn enforcement_enabled(&self, _: &Caller, _: &Repository) {}

    async fn enforcement_disabled(&self, _: &Caller, _: &Repository) {}

    async fn enforcement_declared(&self, _: &Repository, _: bool) {}

    async fn declared_itself(&self, _: &Repository) {}

    async fn retirement_declared(&self, _: &Repository, _: bool) {}

    async fn upstream_declared(&self, _: &Repository, _: &Upstream) {}

    async fn members_declared(&self, _: &Repository, _: &[RepositoryName]) {}
}
