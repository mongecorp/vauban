//! The registry's list asks provenance which artefacts carry a signature that verifies.

use vauban_provenance::contract::{HeldUnder, VerifiedSignatures};
use vauban_registry::application::port::{ListedPlacement, SignaturesUnavailable, SignedArtefacts};

/// Which listed artefacts carry a signature that verifies, as provenance keeps them.
pub struct SignaturesKept<V>(pub V);

impl<V: VerifiedSignatures> SignedArtefacts for SignaturesKept<V> {
    async fn signed_among(
        &self,
        listed: &[ListedPlacement],
    ) -> Result<Vec<bool>, SignaturesUnavailable> {
        let held: Vec<HeldUnder> = listed
            .iter()
            .map(|listed| HeldUnder {
                artefact: listed.digest.to_string(),
                authority: listed.placement.authority,
            })
            .collect();
        self.0
            .verified_among(&held)
            .await
            .map_err(|error| SignaturesUnavailable(Box::new(error)))
    }
}
