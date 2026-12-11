use std::future::Future;

#[derive(Debug, thiserror::Error)]
#[error("the composition read model is unavailable: {0}")]
pub struct ReadModelError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Which of many artefacts have their composition recorded undetermined: partial or unknown, as
/// the overview counts them. One not yet composed is not among them.
pub trait UndeterminedCompositions: Send + Sync {
    /// One answer per digest, in the order asked.
    fn undetermined_among(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<Vec<bool>, ReadModelError>> + Send;
}
