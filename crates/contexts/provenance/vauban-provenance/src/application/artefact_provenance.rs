//! The provenances attached to an artefact, for a caller who may read it somewhere.

use vauban_identity_contract::Caller;
use vauban_registry::contract::{ArtefactPlacements, MAVEN_JAR, NPM_TARBALL, PlacementsError};
use vauban_storage::contract::{Digest, DigestError};

use super::port::{KeptProvenance, KeptProvenances, ProvenanceSignature};
use crate::contract::{AttachmentsReading, ReadModelError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtefactProvenance {
    /// Those attached in a repository the caller may read.
    Read(Vec<KeptProvenance>),
    /// What was pushed is not read for its provenance yet, or what was kept is not checked yet.
    NotReadYet,
    /// Provenance is read for images alone; an npm or Maven package's never is.
    NeverReadForThisKind,
}

#[derive(Debug, thiserror::Error)]
pub enum ArtefactProvenanceError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Provenances(#[from] ReadModelError),
    #[error("a kept attestation is named by no digest: {0}")]
    Attestation(#[from] DigestError),
}

/// None alike when the caller may read the artefact nowhere and when no repository holds it.
pub async fn artefact_provenance(
    placements: &impl ArtefactPlacements,
    kept: &(impl KeptProvenances + AttachmentsReading),
    caller: &Caller,
    digest: &Digest,
) -> Result<Option<ArtefactProvenance>, ArtefactProvenanceError> {
    let readable = placements.readable(caller, digest).await?;
    if readable.is_empty() {
        return Ok(None);
    }
    let is_a_package = readable
        .iter()
        .any(|placement| [NPM_TARBALL, MAVEN_JAR].contains(&placement.media_type.as_str()));
    if is_a_package {
        return Ok(Some(ArtefactProvenance::NeverReadForThisKind));
    }
    let artefact = digest.to_string();
    if kept.is_any_unread(std::slice::from_ref(digest)).await? {
        return Ok(Some(ArtefactProvenance::NotReadYet));
    }
    let provenances = kept.kept(&artefact).await?;
    if provenances
        .iter()
        .any(|provenance| provenance.signature == ProvenanceSignature::Unchecked)
    {
        return Ok(Some(ArtefactProvenance::NotReadYet));
    }
    let mut visible = Vec::new();
    for provenance in provenances {
        let attestation: Digest = provenance.attestation_digest.parse()?;
        if !placements.readable(caller, &attestation).await?.is_empty() {
            visible.push(provenance);
        }
    }
    Ok(Some(ArtefactProvenance::Read(visible)))
}
