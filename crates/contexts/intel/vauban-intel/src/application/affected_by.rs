//! What an advisory affects across every held artefact: affected, undetermined, unaffected. Only
//! an artefact of complete composition is ever counted unaffected, one no repository holds is
//! counted in no group, and the affected are listed released first.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;

use vauban_composition::contract::{CompleteCompositions, ReadModelError};
use vauban_identity_contract::Caller;
use vauban_registry::contract::{
    ArtefactHoldings, HeldArtefacts, HeldArtefactsUnavailable, HoldingsError,
};
use vauban_storage::contract::Digest;

use super::port::{
    AdvisoryReference, AdvisoryResolution, AffectedAccess, AffectedArtefacts, ArtefactFound,
    FeedsAccessError, ResolvedAdvisory,
};
use crate::contract::FindingsUnavailable;

const PAGE: usize = 50;

#[derive(Debug, thiserror::Error)]
pub enum AffectedByError {
    #[error("only an install administrator may ask what an advisory affects")]
    NotAdministrator,
    #[error(transparent)]
    Access(#[from] FeedsAccessError),
    #[error(transparent)]
    Findings(#[from] FindingsUnavailable),
    #[error(transparent)]
    Compositions(#[from] ReadModelError),
    #[error(transparent)]
    Held(#[from] HeldArtefactsUnavailable),
    #[error(transparent)]
    Holdings(#[from] HoldingsError),
}

/// How the held artefacts stand against an advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedAnswer {
    /// The records the id names, in each feed that knows it.
    pub advisories: Vec<ResolvedAdvisory>,
    pub affected: AffectedGroup,
    /// Held, not found affected, and not of a complete composition: not known to be unaffected.
    pub undetermined: u64,
    pub unaffected: u64,
}

/// The held artefacts any of the records is found in: how many, and a page of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedGroup {
    pub count: u64,
    pub artefacts: Vec<AffectedArtefact>,
    /// The last one listed, when more follow it.
    pub next: Option<AffectedCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedArtefact {
    pub digest: String,
    /// Each repository that holds it, by name.
    pub repositories: Vec<String>,
    /// Held by a repository declared `immutable`.
    pub is_released: bool,
    /// The records found in it.
    pub advisories: Vec<AdvisoryReference>,
}

/// Where a page of affected artefacts ends: released first, then by digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedCursor {
    pub is_released: bool,
    pub digest: String,
}

impl AffectedArtefact {
    fn position(&self) -> (bool, &str) {
        (!self.is_released, &self.digest)
    }
}

impl AffectedCursor {
    fn position(&self) -> (bool, &str) {
        (!self.is_released, &self.digest)
    }
}

/// What an advisory affects, asked by its id.
pub trait FindAffected: Send + Sync {
    /// None for an id no feed knows.
    fn answer(
        &self,
        caller: &Caller,
        id: &str,
        after: Option<&AffectedCursor>,
    ) -> impl Future<Output = Result<Option<AffectedAnswer>, AffectedByError>> + Send;
}

pub struct AffectedBy<A, V, F, C, H> {
    access: A,
    resolution: V,
    findings: F,
    compositions: C,
    held: H,
}

impl<A, V, F, C, H> AffectedBy<A, V, F, C, H> {
    pub fn new(access: A, resolution: V, findings: F, compositions: C, held: H) -> Self {
        Self {
            access,
            resolution,
            findings,
            compositions,
            held,
        }
    }
}

impl<A, V, F, C, H> AffectedBy<A, V, F, C, H>
where
    H: ArtefactHoldings,
{
    /// The found artefacts some repository holds, released first.
    async fn held_among(
        &self,
        found: Vec<ArtefactFound>,
    ) -> Result<Vec<AffectedArtefact>, HoldingsError> {
        let digests: Vec<Digest> = found
            .iter()
            .filter_map(|artefact| artefact.digest.parse().ok())
            .collect();
        let mut holders: HashMap<String, (BTreeSet<String>, bool)> = HashMap::new();
        for holding in self.held.held(&digests).await? {
            let (repositories, is_released) =
                holders.entry(holding.digest.to_string()).or_default();
            repositories.insert(holding.repository);
            *is_released |= holding.is_released;
        }
        let mut affected: Vec<AffectedArtefact> = found
            .into_iter()
            .filter_map(|artefact| {
                let (repositories, is_released) = holders.remove(&artefact.digest)?;
                Some(AffectedArtefact {
                    digest: artefact.digest,
                    repositories: repositories.into_iter().collect(),
                    is_released,
                    advisories: artefact.advisories,
                })
            })
            .collect();
        affected.sort_by(|a, b| a.position().cmp(&b.position()));
        Ok(affected)
    }
}

/// The page that follows `after` among `affected`, already in order.
fn page_after(affected: &[AffectedArtefact], after: Option<&AffectedCursor>) -> AffectedGroup {
    let start = after.map_or(0, |cursor| {
        affected.partition_point(|artefact| artefact.position() <= cursor.position())
    });
    let rest = &affected[start..];
    let artefacts: Vec<AffectedArtefact> = rest.iter().take(PAGE).cloned().collect();
    let next = (rest.len() > PAGE).then(|| {
        let last = &artefacts[PAGE - 1];
        AffectedCursor {
            is_released: last.is_released,
            digest: last.digest.clone(),
        }
    });
    AffectedGroup {
        count: affected.len() as u64,
        artefacts,
        next,
    }
}

impl<A, V, F, C, H> FindAffected for AffectedBy<A, V, F, C, H>
where
    A: AffectedAccess,
    V: AdvisoryResolution,
    F: AffectedArtefacts,
    C: CompleteCompositions,
    H: HeldArtefacts + ArtefactHoldings,
{
    async fn answer(
        &self,
        caller: &Caller,
        id: &str,
        after: Option<&AffectedCursor>,
    ) -> Result<Option<AffectedAnswer>, AffectedByError> {
        if !self.access.may_ask(caller).await? {
            return Err(AffectedByError::NotAdministrator);
        }
        let advisories = self.resolution.resolve(id).await?;
        if advisories.is_empty() {
            return Ok(None);
        }
        let references: Vec<AdvisoryReference> = advisories
            .iter()
            .map(|resolved| resolved.advisory.clone())
            .collect();
        let found = self.findings.affected(&references).await?;
        let affected = self.held_among(found).await?;
        let affected_digests: Vec<String> = affected
            .iter()
            .map(|artefact| artefact.digest.clone())
            .collect();
        let unheld = self.held.unheld().await?;
        let complete_and_held = self
            .compositions
            .complete()
            .await?
            .saturating_sub(self.compositions.complete_among(&unheld).await?);
        let complete_and_affected = self.compositions.complete_among(&affected_digests).await?;
        let unaffected = complete_and_held.saturating_sub(complete_and_affected);
        let held = self.held.held_artefacts().await?;
        let affected = page_after(&affected, after);
        Ok(Some(AffectedAnswer {
            advisories,
            undetermined: held.saturating_sub(affected.count + unaffected),
            affected,
            unaffected,
        }))
    }
}
