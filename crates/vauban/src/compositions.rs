//! Which artefacts' composition is undetermined, as composition records it, for the registry's
//! list: registry cannot depend on composition, which depends on it.

use vauban_composition::contract::UndeterminedCompositions as RecordedUndetermined;
use vauban_registry::application::port::{CompositionsUnavailable, UndeterminedCompositions};

/// Composition's record of undetermined compositions, answered as the registry asks.
pub struct RecordedCompositions<C>(pub C);

impl<C: RecordedUndetermined> UndeterminedCompositions for RecordedCompositions<C> {
    async fn undetermined_among(
        &self,
        digests: &[String],
    ) -> Result<Vec<bool>, CompositionsUnavailable> {
        self.0
            .undetermined_among(digests)
            .await
            .map_err(|error| CompositionsUnavailable(Box::new(error)))
    }
}
