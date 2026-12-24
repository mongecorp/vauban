//! What an advisory affects across every held artefact an administrator, or the artefacts a reader
//! may read: affected, undetermined, unaffected. Only an artefact of complete composition is ever
//! counted unaffected, and one no repository holds, or that is attached to an image, is counted in no
//! group.

mod answer;

use std::collections::{HashMap, HashSet};
use std::future::Future;

use vauban_composition::contract::{CompleteCompositions, IncompleteComposition, ReadModelError};
use vauban_identity_contract::Caller;
use vauban_policy_contract::{ArtefactsJudgedOnClaims, JudgedOnClaims, JudgedOnClaimsUnavailable};
use vauban_registry::contract::{
    ArtefactHoldings, HeldArtefactsUnavailable, HeldUnder, HoldingsError, Placement,
    PlacementsAmong, PlacementsError, ReadableAuthorities, ReadableAuthoritiesUnavailable,
};
use vauban_storage::contract::Digest;

use super::port::{
    AdvisoryReference, AdvisoryResolution, AffectedAccess, AffectedArtefacts, ArtefactFound,
    FeedsAccessError,
};
use crate::contract::FindingsUnavailable;
use answer::{cause_of, causes, in_list_order, page_after, records_listed};

pub use answer::{
    AffectedAnswer, AffectedArtefact, AffectedGroup, CauseCount, PageCursor, Pages,
    UndeterminedArtefact, UndeterminedCause, UndeterminedGroup,
};

#[derive(Debug, thiserror::Error)]
pub enum AffectedByError {
    #[error(transparent)]
    Access(#[from] FeedsAccessError),
    #[error(transparent)]
    Readable(#[from] ReadableAuthoritiesUnavailable),
    #[error(transparent)]
    Findings(#[from] FindingsUnavailable),
    #[error(transparent)]
    Compositions(#[from] ReadModelError),
    #[error(transparent)]
    Held(#[from] HeldArtefactsUnavailable),
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    JudgedOnClaims(#[from] JudgedOnClaimsUnavailable),
    #[error(transparent)]
    Holdings(#[from] HoldingsError),
}

/// What an advisory affects, asked by its id.
pub trait FindAffected: Send + Sync {
    /// None for an id no feed knows.
    fn answer(
        &self,
        caller: &Caller,
        id: &str,
        pages: Pages,
    ) -> impl Future<Output = Result<Option<AffectedAnswer>, AffectedByError>> + Send;
}

pub struct AffectedBy<A, R, V, F, C, H, P, J> {
    access: A,
    readable: R,
    resolution: V,
    findings: F,
    compositions: C,
    held: H,
    placements: P,
    judged: J,
}

impl<A, R, V, F, C, H, P, J> AffectedBy<A, R, V, F, C, H, P, J> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        access: A,
        readable: R,
        resolution: V,
        findings: F,
        compositions: C,
        held: H,
        placements: P,
        judged: J,
    ) -> Self {
        Self {
            access,
            readable,
            resolution,
            findings,
            compositions,
            held,
            placements,
            judged,
        }
    }
}

/// What an answer counts: each artefact held where the caller may read, by digest, and whether it
/// is released there.
struct Counted {
    /// The declared repositories the caller may read; none when they may read every one.
    authorities: Option<Vec<uuid::Uuid>>,
    held: HashMap<String, bool>,
}

impl Counted {
    fn admits(&self, authority: uuid::Uuid) -> bool {
        self.authorities
            .as_ref()
            .is_none_or(|readable| readable.contains(&authority))
    }
}

impl<A, R, V, F, C, H, P, J> AffectedBy<A, R, V, F, C, H, P, J>
where
    A: AffectedAccess,
    R: ReadableAuthorities,
    F: AffectedArtefacts,
    C: CompleteCompositions,
    H: HeldUnder + ArtefactHoldings,
    P: PlacementsAmong,
    J: ArtefactsJudgedOnClaims,
{
    async fn counted_for(&self, caller: &Caller) -> Result<Counted, AffectedByError> {
        let authorities = if self.access.may_ask(caller).await? {
            None
        } else {
            Some(self.readable.readable(caller).await?)
        };
        let held = self.held.held_under(authorities.as_deref()).await?;
        Ok(Counted {
            authorities,
            held: held
                .into_iter()
                .map(|artefact| (artefact.digest, artefact.is_released))
                .collect(),
        })
    }

    /// The artefacts `counted` among those `found`, in list order.
    fn affected(found: Vec<ArtefactFound>, counted: &Counted) -> Vec<AffectedArtefact> {
        let mut affected: Vec<AffectedArtefact> = found
            .into_iter()
            .filter_map(|artefact| {
                Some(AffectedArtefact {
                    is_released: *counted.held.get(&artefact.digest)?,
                    digest: artefact.digest,
                    advisories: artefact.advisories,
                })
            })
            .collect();
        in_list_order(&mut affected);
        affected
    }

    /// The artefacts `counted` among those of partial or unknown composition, not among
    /// `affected`, in list order.
    fn incomplete(
        incomplete: Vec<IncompleteComposition>,
        affected: &HashSet<&str>,
        counted: &Counted,
    ) -> Vec<UndeterminedArtefact> {
        let mut undetermined: Vec<UndeterminedArtefact> = incomplete
            .into_iter()
            .filter(|composition| !affected.contains(composition.artefact_digest.as_str()))
            .filter_map(|composition| {
                Some(UndeterminedArtefact {
                    is_released: *counted.held.get(&composition.artefact_digest)?,
                    cause: cause_of(&composition.quality)?,
                    digest: composition.artefact_digest,
                })
            })
            .collect();
        in_list_order(&mut undetermined);
        undetermined
    }

    /// How many of the artefacts `counted` are of complete composition and not among `affected`.
    async fn unaffected(
        &self,
        affected: &HashSet<&str>,
        counted: &Counted,
    ) -> Result<u64, ReadModelError> {
        let others: Vec<String> = counted
            .held
            .keys()
            .filter(|digest| !affected.contains(digest.as_str()))
            .cloned()
            .collect();
        self.compositions.complete_among(&others).await
    }

    /// Where each of the artefacts `listed` is held, as far as the caller may read.
    async fn placements_of(
        &self,
        listed: impl Iterator<Item = &String> + Send,
        counted: &Counted,
    ) -> Result<HashMap<String, Vec<Placement>>, PlacementsError> {
        let listed: Vec<Digest> = listed.filter_map(|digest| digest.parse().ok()).collect();
        let placements = self.placements.placements_among(&listed).await?;
        Ok(placements
            .into_iter()
            .map(|(digest, mut placements)| {
                placements.retain(|placement| counted.admits(placement.authority));
                (digest.to_string(), placements)
            })
            .collect())
    }

    /// How many of the `undetermined` were `judged` on a supplied SBOM where the caller may read.
    async fn judged_on_supplied(
        &self,
        judged: Vec<JudgedOnClaims>,
        undetermined: &[UndeterminedArtefact],
        counted: &Counted,
    ) -> Result<u64, HoldingsError> {
        let undetermined: HashSet<&str> = undetermined.iter().map(|a| a.digest.as_str()).collect();
        let judged: Vec<JudgedOnClaims> = judged
            .into_iter()
            .filter(|judged| undetermined.contains(judged.digest.as_str()))
            .collect();
        if counted.authorities.is_none() {
            let judged: HashSet<&str> = judged.iter().map(|j| j.digest.as_str()).collect();
            return Ok(judged.len() as u64);
        }
        if judged.is_empty() {
            return Ok(0);
        }
        let digests: HashSet<Digest> = judged
            .iter()
            .filter_map(|j| j.digest.parse().ok())
            .collect();
        let digests: Vec<Digest> = digests.into_iter().collect();
        let readable_holdings: HashSet<(String, String)> = self
            .held
            .held(&digests)
            .await?
            .into_iter()
            .filter(|holding| counted.admits(holding.authority))
            .map(|holding| (holding.repository, holding.digest.to_string()))
            .collect();
        let readable: HashSet<&str> = judged
            .iter()
            .filter(|judged| {
                readable_holdings.contains(&(judged.repository.clone(), judged.digest.clone()))
            })
            .map(|judged| judged.digest.as_str())
            .collect();
        Ok(readable.len() as u64)
    }
}

impl<A, R, V, F, C, H, P, J> FindAffected for AffectedBy<A, R, V, F, C, H, P, J>
where
    A: AffectedAccess,
    R: ReadableAuthorities,
    V: AdvisoryResolution,
    F: AffectedArtefacts,
    C: CompleteCompositions,
    H: HeldUnder + ArtefactHoldings,
    P: PlacementsAmong,
    J: ArtefactsJudgedOnClaims,
{
    async fn answer(
        &self,
        caller: &Caller,
        id: &str,
        pages: Pages,
    ) -> Result<Option<AffectedAnswer>, AffectedByError> {
        let advisories = self.resolution.resolve(id).await?;
        if advisories.is_empty() {
            return Ok(None);
        }
        let references: Vec<AdvisoryReference> = advisories
            .iter()
            .map(|resolved| resolved.advisory.clone())
            .collect();
        let (counted, found, incomplete) = tokio::try_join!(
            self.counted_for(caller),
            async { Ok(self.findings.affected(&references).await?) },
            async { Ok(self.compositions.incomplete().await?) },
        )?;
        let affected = Self::affected(found, &counted);
        let are_affected: HashSet<&str> = affected.iter().map(|a| a.digest.as_str()).collect();
        let incomplete = Self::incomplete(incomplete, &are_affected, &counted);
        let (unaffected, judged_on_supplied) = tokio::try_join!(
            async { Ok::<_, AffectedByError>(self.unaffected(&are_affected, &counted).await?) },
            async {
                let judged = self.judged.judged_on_claims().await?;
                Ok(self
                    .judged_on_supplied(judged, &incomplete, &counted)
                    .await?)
            },
        )?;
        let held = counted.held.len() as u64;
        let undetermined = held.saturating_sub(affected.len() as u64 + unaffected);
        let not_analysed = undetermined.saturating_sub(incomplete.len() as u64);
        let (affected_page, affected_next) = page_after(&affected, pages.affected_after.as_ref());
        let (undetermined_page, undetermined_next) =
            page_after(&incomplete, pages.undetermined_after.as_ref());
        let (advisories, more_advisories) = records_listed(advisories, &affected);
        let listed = affected_page.iter().map(|artefact| &artefact.digest);
        let listed = listed.chain(undetermined_page.iter().map(|artefact| &artefact.digest));
        let placements = self.placements_of(listed, &counted).await?;
        Ok(Some(AffectedAnswer {
            advisories,
            more_advisories,
            affected: AffectedGroup {
                count: affected.len() as u64,
                artefacts: affected_page,
                next: affected_next,
            },
            undetermined: UndeterminedGroup {
                count: undetermined,
                causes: causes(&incomplete, not_analysed),
                artefacts: undetermined_page,
                next: undetermined_next,
            },
            unaffected,
            judged_on_supplied,
            placements,
        }))
    }
}
