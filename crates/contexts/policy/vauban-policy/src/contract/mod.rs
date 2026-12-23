//! What other contexts read of policy, through these traits only.

use std::future::Future;

use time::OffsetDateTime;

/// Whether anyone has set the install's policy: until then the default holds, at version 0.
pub trait PolicyState: Send + Sync {
    fn is_policy_set(&self) -> impl Future<Output = Result<bool, PolicyStateUnavailable>> + Send;
}

/// How many waivers in force lapse within the notice the register shows them by.
pub trait ExpiringWaivers: Send + Sync {
    fn waivers_expiring(
        &self,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, PolicyStateUnavailable>> + Send;
}

/// How many pulls every replica served without a verdict since a moment, by whole hours.
pub trait UnevaluatedPullActivity: Send + Sync {
    fn unevaluated_since(
        &self,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, PolicyStateUnavailable>> + Send;

    /// The first hour since a moment in which any replica served a pull without a verdict.
    fn first_unevaluated_since(
        &self,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, PolicyStateUnavailable>> + Send;
}

/// How many pulls every replica refused because policy could not be asked since a moment, by whole
/// hours: a client that asks again is counted again.
pub trait UnavailablePullActivity: Send + Sync {
    fn unavailable_since(
        &self,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, PolicyStateUnavailable>> + Send;

    /// The first hour since a moment in which any replica refused a pull so.
    fn first_unavailable_since(
        &self,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, PolicyStateUnavailable>> + Send;
}

/// The released artefacts an advisory set made non-compliant since a moment.
pub trait NonComplianceActivity: Send + Sync {
    fn became_non_compliant_since(
        &self,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<BecameNonCompliantSince, PolicyStateUnavailable>> + Send;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BecameNonCompliantSince {
    /// Each released artefact counted once per repository, however many sets refused it.
    pub artefacts: u64,
    /// The newest advisory set among those that made one non-compliant; none when none did.
    pub latest_advisory_set: Option<i64>,
}

#[derive(Debug, thiserror::Error)]
#[error("the policy state is unavailable: {0}")]
pub struct PolicyStateUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);
