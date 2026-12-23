use std::future::Future;

use super::{HeldUnder, ReadModelError};

/// Which artefacts carry a signature that verifies, where each is held.
pub trait VerifiedSignatures: Send + Sync {
    /// One answer per artefact, in the order asked: whether it carries a keyless signature that
    /// verifies, whoever signed it, or one made with a key the trust of `authority` declares.
    fn verified_among(
        &self,
        held: &[HeldUnder],
    ) -> impl Future<Output = Result<Vec<bool>, ReadModelError>> + Send;
}
