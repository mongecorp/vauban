use std::future::Future;

use time::OffsetDateTime;
use uuid::Uuid;

/// A component an advisory affects, in an artefact as one repository holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldFinding {
    pub digest: String,
    pub repository: String,
    /// The declared repository the holding is judged under.
    pub authority: Uuid,
    pub component: String,
}

/// Which held findings of an advisory a waiver in force suppresses, as judging applies waivers.
pub trait WaiversInForce: Send + Sync {
    /// One answer per held finding, in the order asked.
    fn covering(
        &self,
        advisory: &str,
        held: &[HeldFinding],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Vec<bool>, WaiversInForceUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the waivers in force are unavailable: {0}")]
pub struct WaiversInForceUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);
