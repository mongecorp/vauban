use vauban_registry::contract::{HeldMediaTypes, MAVEN_JAR, NPM_TARBALL};
use vauban_storage::contract::Digest;

use crate::contract::{HeldUnder, ProvenanceRead, ProvenanceStandings, ReadModelError};

use super::port::KeptProvenanceStandings;

/// How the provenances attached to an artefact stand where it is held; for a package, that none
/// is read.
pub struct ProvenancesUnderTrust<K, H> {
    pub kept: K,
    pub held: H,
}

impl<K: KeptProvenanceStandings, H: HeldMediaTypes> ProvenanceStandings
    for ProvenancesUnderTrust<K, H>
{
    async fn provenances(&self, held: &HeldUnder) -> Result<ProvenanceRead, ReadModelError> {
        let artefact: Digest = held
            .artefact
            .parse()
            .map_err(|error| ReadModelError(Box::new(error)))?;
        let media_types = self
            .held
            .media_types_of(&artefact)
            .await
            .map_err(|error| ReadModelError(Box::new(error)))?;
        let is_a_package = media_types
            .iter()
            .any(|media_type| [NPM_TARBALL, MAVEN_JAR].contains(&media_type.as_str()));
        if is_a_package {
            return Ok(ProvenanceRead::NotReadForPackages);
        }
        Ok(ProvenanceRead::Attached(
            self.kept.kept_provenances(held).await?,
        ))
    }
}
