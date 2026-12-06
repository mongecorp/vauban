use std::future::Future;

use vauban_storage::contract::Digest;

use crate::domain::{Policy, Verdict, VerdictKey};

/// Where verdicts are cached under their key: safe to be absent, since a miss computes.
pub trait VerdictCache: Send + Sync {
    fn find(
        &self,
        key: &VerdictKey,
    ) -> impl Future<Output = Result<Option<Verdict>, VerdictCacheError>> + Send;

    /// Keeping a verdict already kept changes nothing.
    fn keep(&self, verdict: &Verdict)
    -> impl Future<Output = Result<(), VerdictCacheError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum VerdictCacheError {
    #[error("the verdict cache is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Where the install's policy is kept, one version after another.
pub trait Policies: Send + Sync {
    /// The policy in force and its version: the default, at version 0, until one is kept.
    fn current(&self) -> impl Future<Output = Result<(i64, Policy), PoliciesError>> + Send;

    /// Keeps `policy` as the version after `superseded`, unless another took its place first.
    fn supersede(
        &self,
        superseded: i64,
        policy: &Policy,
    ) -> impl Future<Output = Result<i64, PoliciesError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum PoliciesError {
    #[error("the policy changed meanwhile")]
    Superseded,
    #[error("the policy is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl<C: VerdictCache> VerdictCache for &C {
    async fn find(&self, key: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        (**self).find(key).await
    }

    async fn keep(&self, verdict: &Verdict) -> Result<(), VerdictCacheError> {
        (**self).keep(verdict).await
    }
}

/// Where the key of an artefact's current verdict is read: every input's version as it stands.
pub trait VerdictKeys: Send + Sync {
    /// `None` while some input has no version for the artefact yet.
    fn current(
        &self,
        repository: &str,
        digest: &Digest,
    ) -> impl Future<Output = Result<Option<VerdictKey>, VerdictKeysError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum VerdictKeysError {
    #[error("the verdict's inputs are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
