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
}

#[derive(Debug, thiserror::Error)]
#[error("the policy state is unavailable: {0}")]
pub struct PolicyStateUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);
