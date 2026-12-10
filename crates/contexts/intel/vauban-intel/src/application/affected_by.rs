//! What an advisory affects across every held artefact: affected, undetermined, unaffected. An
//! artefact whose composition is not determined is never counted unaffected.

use vauban_composition::contract::{DeterminedCompositions, ReadModelError};
use vauban_registry::contract::{HeldArtefacts, HeldArtefactsUnavailable};

use super::port::{AdvisoryReference, AdvisoryResolution, AffectedArtefacts};
use crate::contract::FindingsUnavailable;

#[derive(Debug, thiserror::Error)]
pub enum AffectedByError {
    #[error(transparent)]
    Findings(#[from] FindingsUnavailable),
    #[error(transparent)]
    Compositions(#[from] ReadModelError),
    #[error(transparent)]
    Held(#[from] HeldArtefactsUnavailable),
}

/// How the held artefacts stand against an advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedAnswer {
    /// The records the id names, in each feed that knows it.
    pub advisories: Vec<AdvisoryReference>,
    pub affected: u64,
    /// Held, but of a composition unknown or not yet analysed: not known to be unaffected.
    pub undetermined: u64,
    pub unaffected: u64,
}

pub struct AffectedBy<V, F, C, H> {
    resolution: V,
    findings: F,
    compositions: C,
    held: H,
}

impl<V, F, C, H> AffectedBy<V, F, C, H>
where
    V: AdvisoryResolution,
    F: AffectedArtefacts,
    C: DeterminedCompositions,
    H: HeldArtefacts,
{
    pub fn new(resolution: V, findings: F, compositions: C, held: H) -> Self {
        Self {
            resolution,
            findings,
            compositions,
            held,
        }
    }

    /// None for an id no feed knows.
    pub async fn answer(&self, id: &str) -> Result<Option<AffectedAnswer>, AffectedByError> {
        let advisories = self.resolution.resolve(id).await?;
        if advisories.is_empty() {
            return Ok(None);
        }
        let affected = self.findings.affected(&advisories).await?;
        let determined = self.compositions.determined().await?;
        let held = self.held.held_artefacts().await?;
        Ok(Some(AffectedAnswer {
            advisories,
            affected,
            undetermined: held.saturating_sub(determined),
            unaffected: determined.saturating_sub(affected),
        }))
    }
}
