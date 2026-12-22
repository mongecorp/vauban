use std::future::Future;

use crate::ReadModelError;

/// Which of many artefacts have a composition recorded, whatever its quality.
pub trait RecordedCompositions: Send + Sync {
    /// One answer per digest, in the order asked.
    fn recorded_among(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<Vec<bool>, ReadModelError>> + Send;
}
