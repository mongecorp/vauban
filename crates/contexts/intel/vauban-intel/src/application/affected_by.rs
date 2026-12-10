//! What an advisory affects across every held artefact: affected, undetermined, unaffected. Only
//! an artefact of complete composition is ever counted unaffected, and one no repository holds is
//! counted in no group.

use std::collections::HashSet;

use vauban_composition::contract::{CompleteCompositions, ReadModelError};
use vauban_registry::contract::{HeldArtefacts, HeldArtefactsUnavailable};

use super::port::{AdvisoryReference, AdvisoryResolution, AffectedArtefacts, ResolvedAdvisory};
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
    pub advisories: Vec<ResolvedAdvisory>,
    pub affected: u64,
    /// Held, not found affected, and not of a complete composition: not known to be unaffected.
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
    C: CompleteCompositions,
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
        let unheld = self.held.unheld().await?;
        let is_unheld: HashSet<&str> = unheld.iter().map(String::as_str).collect();
        let references: Vec<AdvisoryReference> = advisories
            .iter()
            .map(|resolved| resolved.advisory.clone())
            .collect();
        let affected: Vec<String> = self
            .findings
            .affected(&references)
            .await?
            .into_iter()
            .filter(|digest| !is_unheld.contains(digest.as_str()))
            .collect();
        let held = self.held.held_artefacts().await?;
        let complete_and_held = self
            .compositions
            .complete()
            .await?
            .saturating_sub(self.compositions.complete_among(&unheld).await?);
        let complete_and_affected = self.compositions.complete_among(&affected).await?;
        let affected = affected.len() as u64;
        let unaffected = complete_and_held.saturating_sub(complete_and_affected);
        Ok(Some(AffectedAnswer {
            advisories,
            affected,
            undetermined: held.saturating_sub(affected + unaffected),
            unaffected,
        }))
    }
}
