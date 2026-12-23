//! What an advisory affects across every held artefact an administrator, or the artefacts a reader
//! may read: affected, undetermined, unaffected. Only an artefact of complete composition is ever
//! counted unaffected, and one no repository holds is counted in no group.

mod answer;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;

use vauban_composition::contract::{CompleteCompositions, ReadModelError};
use vauban_identity_contract::Caller;
use vauban_registry::contract::{
    ArtefactHoldings, HeldArtefacts, HeldArtefactsUnavailable, HeldUnder, HoldingsError,
    ReadableAuthorities, ReadableAuthoritiesUnavailable,
};
use vauban_storage::contract::Digest;

use super::port::{
    AdvisoryReference, AdvisoryResolution, AffectedAccess, AffectedArtefacts, FeedsAccessError,
};
use crate::contract::FindingsUnavailable;
use answer::{cause_of, causes, in_list_order, page_after};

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

pub struct AffectedBy<A, R, V, F, C, H> {
    access: A,
    readable: R,
    resolution: V,
    findings: F,
    compositions: C,
    held: H,
}

impl<A, R, V, F, C, H> AffectedBy<A, R, V, F, C, H> {
    pub fn new(
        access: A,
        readable: R,
        resolution: V,
        findings: F,
        compositions: C,
        held: H,
    ) -> Self {
        Self {
            access,
            readable,
            resolution,
            findings,
            compositions,
            held,
        }
    }
}

/// Whose holdings an answer counts: every one of the install, or those under the declared
/// repositories a reader may read, by authority.
enum Scope {
    Install,
    Authorities(Vec<uuid::Uuid>),
}

impl Scope {
    fn admits(&self, authority: &uuid::Uuid) -> bool {
        match self {
            Self::Install => true,
            Self::Authorities(readable) => readable.contains(authority),
        }
    }
}

/// The repositories that hold an artefact, and whether any of them is released.
#[derive(Default)]
struct Holders {
    repositories: BTreeSet<String>,
    is_released: bool,
}

impl<A, R, V, F, C, H> AffectedBy<A, R, V, F, C, H>
where
    F: AffectedArtefacts,
    C: CompleteCompositions,
    H: HeldArtefacts + ArtefactHoldings + HeldUnder,
{
    /// Who in `scope` holds each of `digests`; a digest none of them holds is left out.
    async fn holders_of(
        &self,
        digests: &[String],
        scope: &Scope,
    ) -> Result<HashMap<String, Holders>, HoldingsError> {
        let digests: Vec<Digest> = digests
            .iter()
            .filter_map(|digest| digest.parse().ok())
            .collect();
        let mut holders: HashMap<String, Holders> = HashMap::new();
        for holding in self.held.held(&digests).await? {
            if !scope.admits(&holding.authority) {
                continue;
            }
            let holder = holders.entry(holding.digest.to_string()).or_default();
            holder.repositories.insert(holding.repository);
            holder.is_released |= holding.is_released;
        }
        Ok(holders)
    }

    /// The held artefacts any of `advisories` is found in, in list order.
    async fn affected(
        &self,
        advisories: &[AdvisoryReference],
        scope: &Scope,
    ) -> Result<Vec<AffectedArtefact>, AffectedByError> {
        let found = self.findings.affected(advisories).await?;
        let digests: Vec<String> = found
            .iter()
            .map(|artefact| artefact.digest.clone())
            .collect();
        let mut holders = self.holders_of(&digests, scope).await?;
        let mut affected: Vec<AffectedArtefact> = found
            .into_iter()
            .filter_map(|artefact| {
                let holder = holders.remove(&artefact.digest)?;
                Some(AffectedArtefact {
                    digest: artefact.digest,
                    repositories: holder.repositories.into_iter().collect(),
                    is_released: holder.is_released,
                    advisories: artefact.advisories,
                })
            })
            .collect();
        in_list_order(&mut affected);
        Ok(affected)
    }

    /// The held artefacts of partial or unknown composition not among `affected`, in list order.
    async fn incomplete(
        &self,
        affected: &[AffectedArtefact],
        scope: &Scope,
    ) -> Result<Vec<UndeterminedArtefact>, AffectedByError> {
        let is_affected: HashSet<&str> = affected.iter().map(|a| a.digest.as_str()).collect();
        let incomplete: Vec<_> = self
            .compositions
            .incomplete()
            .await?
            .into_iter()
            .filter(|composition| !is_affected.contains(composition.artefact_digest.as_str()))
            .collect();
        let digests: Vec<String> = incomplete
            .iter()
            .map(|composition| composition.artefact_digest.clone())
            .collect();
        let mut holders = self.holders_of(&digests, scope).await?;
        let mut undetermined: Vec<UndeterminedArtefact> = incomplete
            .into_iter()
            .filter_map(|composition| {
                let cause = cause_of(&composition.quality)?;
                let holder = holders.remove(&composition.artefact_digest)?;
                Some(UndeterminedArtefact {
                    digest: composition.artefact_digest,
                    repositories: holder.repositories.into_iter().collect(),
                    is_released: holder.is_released,
                    cause,
                })
            })
            .collect();
        in_list_order(&mut undetermined);
        Ok(undetermined)
    }

    /// How many artefacts `scope` holds, and how many of them are of complete composition and
    /// not among `affected`.
    async fn held_and_unaffected(
        &self,
        affected: &[AffectedArtefact],
        scope: &Scope,
    ) -> Result<(u64, u64), AffectedByError> {
        let affected: Vec<String> = affected.iter().map(|a| a.digest.clone()).collect();
        let (held, complete_and_held) = match scope {
            Scope::Install => {
                let unheld = self.held.unheld().await?;
                let complete = self
                    .compositions
                    .complete()
                    .await?
                    .saturating_sub(self.compositions.complete_among(&unheld).await?);
                (self.held.held_artefacts().await?, complete)
            }
            Scope::Authorities(readable) => {
                let held = self.held.held_under(readable).await?;
                let complete = self.compositions.complete_among(&held).await?;
                (held.len() as u64, complete)
            }
        };
        let complete_and_affected = self.compositions.complete_among(&affected).await?;
        Ok((
            held,
            complete_and_held.saturating_sub(complete_and_affected),
        ))
    }
}

impl<A, R, V, F, C, H> FindAffected for AffectedBy<A, R, V, F, C, H>
where
    A: AffectedAccess,
    R: ReadableAuthorities,
    V: AdvisoryResolution,
    F: AffectedArtefacts,
    C: CompleteCompositions,
    H: HeldArtefacts + ArtefactHoldings + HeldUnder,
{
    async fn answer(
        &self,
        caller: &Caller,
        id: &str,
        pages: Pages,
    ) -> Result<Option<AffectedAnswer>, AffectedByError> {
        let scope = match self.access.may_ask(caller).await? {
            true => Scope::Install,
            false => Scope::Authorities(self.readable.readable(caller).await?),
        };
        let advisories = self.resolution.resolve(id).await?;
        if advisories.is_empty() {
            return Ok(None);
        }
        let references: Vec<AdvisoryReference> = advisories
            .iter()
            .map(|resolved| resolved.advisory.clone())
            .collect();
        let affected = self.affected(&references, &scope).await?;
        let incomplete = self.incomplete(&affected, &scope).await?;
        let (held, unaffected) = self.held_and_unaffected(&affected, &scope).await?;
        let undetermined = held.saturating_sub(affected.len() as u64 + unaffected);
        let not_analysed = undetermined.saturating_sub(incomplete.len() as u64);
        let (affected_page, affected_next) = page_after(&affected, pages.affected_after.as_ref());
        let (undetermined_page, undetermined_next) =
            page_after(&incomplete, pages.undetermined_after.as_ref());
        Ok(Some(AffectedAnswer {
            advisories,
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
        }))
    }
}
