//! Where an artefact is held, filtered to what the caller may read; a tag resolved likewise; and
//! what the registry holds, listed likewise.

use std::collections::HashSet;

use vauban_composition_contract::{ReadModelError, UndeterminedCompositions};
use vauban_identity_contract::Caller;
use vauban_intel_contract::{UncomparedComponents, UncomparedUnavailable};
use vauban_policy_contract::{HeldArtefact, VerdictState, VerdictStates, VerdictStatesUnavailable};
use vauban_storage::contract::Digest;

use super::port::{
    ArtefactQuery, ListCursor, ListedPlacement, Placements, Repositories, RepositoriesError,
    RepositoryReading, SignaturesUnavailable, SignedArtefacts,
};
use super::reached;
use crate::contract::{
    ArtefactPlacements, ArtefactTags, Placement, PlacementsError, Pulled, PulledPlacements,
};
use crate::domain::{Repository, RepositoryKind, RepositoryName, ResolutionOrder, Upstream};

/// How many placements a page of the artefacts list holds.
pub const ARTEFACTS_PAGE: u32 = 50;

/// How many pages of placements a list reads before it answers, when what it leaves out, a
/// referrer attached to its image or what a narrowing passes over, leaves a page short.
pub const VERDICT_SCAN_PAGES: u32 = 4;

/// What a list is narrowed to beyond its query: a verdict, artefacts of undetermined composition,
/// and artefacts carrying a signature that verifies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Narrowing {
    pub verdict: Option<VerdictState>,
    pub is_composition_undetermined: bool,
    pub is_signed: bool,
}

/// What the list asks of other contexts about each placement it reads.
pub struct ListFacts<V, C, G, N> {
    pub verdicts: V,
    pub compositions: C,
    pub signatures: G,
    pub comparisons: N,
}

/// A placement, where its verdict stands, none where there is nothing to judge, and how many of the
/// artefact's components were not compared with any advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedPlacement {
    pub listed: ListedPlacement,
    pub verdict: Option<VerdictState>,
    pub uncompared: u64,
}

/// Where an artefact is held, and the upstream it was downloaded from where a remote holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownPlacement {
    pub placement: Placement,
    pub upstream: Option<Upstream>,
}

/// A page of the artefacts list, and where the next one starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtefactsPage {
    pub placements: Vec<JudgedPlacement>,
    /// Present while more placements may follow, even after a page short of full.
    pub next: Option<ListCursor>,
    /// How many placements a page narrowed by verdict passed over as not judged yet.
    pub pending_left_out: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum ListError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Verdicts(#[from] VerdictStatesUnavailable),
    #[error(transparent)]
    Compositions(#[from] ReadModelError),
    #[error(transparent)]
    Signatures(#[from] SignaturesUnavailable),
    #[error(transparent)]
    Comparisons(#[from] UncomparedUnavailable),
}

/// Whether each placement read has an undetermined composition, asked only of a list narrowed so.
async fn undetermined_of(
    read: &[ListedPlacement],
    wanted: Narrowing,
    compositions: &impl UndeterminedCompositions,
) -> Result<Vec<bool>, ReadModelError> {
    if !wanted.is_composition_undetermined {
        return Ok(vec![false; read.len()]);
    }
    let digests: Vec<String> = read
        .iter()
        .map(|listed| listed.digest.to_string())
        .collect();
    compositions.undetermined_among(&digests).await
}

/// Whether each placement read carries a signature that verifies, asked only of a list narrowed so.
async fn signed_of(
    read: &[ListedPlacement],
    wanted: Narrowing,
    signatures: &impl SignedArtefacts,
) -> Result<Vec<bool>, SignaturesUnavailable> {
    if !wanted.is_signed {
        return Ok(vec![false; read.len()]);
    }
    signatures.signed_among(read).await
}

/// `page` with the count of each artefact it shows, asked once for them all.
async fn with_uncompared(
    mut page: ArtefactsPage,
    comparisons: &impl UncomparedComponents,
) -> Result<ArtefactsPage, ListError> {
    if page.placements.is_empty() {
        return Ok(page);
    }
    let digests: Vec<String> = page
        .placements
        .iter()
        .map(|judged| judged.listed.digest.to_string())
        .collect();
    let counts = comparisons.uncompared_among(&digests).await?;
    for (judged, uncompared) in page.placements.iter_mut().zip(counts) {
        judged.uncompared = uncompared;
    }
    Ok(page)
}

/// Where the verdict of each placement read stands; none, and not asked, where there is nothing to
/// judge. An index is judged image by image, unless it is attached to its image.
async fn verdicts_of(
    read: &[ListedPlacement],
    verdicts: &impl VerdictStates,
) -> Result<Vec<Option<VerdictState>>, VerdictStatesUnavailable> {
    let mut states = verdicts.of(&judged(read)).await?.into_iter();
    Ok(read
        .iter()
        .map(|listed| (!listed.placement.is_pom()).then(|| states.next())?)
        .zip(read)
        .map(|(state, listed)| match state {
            Some(state) if listed.placement.is_index() && state != VerdictState::Attached => {
                Some(VerdictState::JudgedByImage)
            }
            state => state,
        })
        .collect())
}

fn judged(read: &[ListedPlacement]) -> Vec<HeldArtefact> {
    read.iter()
        .filter(|listed| !listed.placement.is_pom())
        .map(|listed| HeldArtefact {
            repository: listed.placement.repository.clone(),
            authority: listed.placement.authority,
            digest: listed.digest.to_string(),
        })
        .collect()
}

pub struct ReadablePlacements<P, R, A> {
    placements: P,
    repositories: R,
    reading: A,
}

impl<P, R, A> ReadablePlacements<P, R, A> {
    pub fn new(placements: P, repositories: R, reading: A) -> Self {
        Self {
            placements,
            repositories,
            reading,
        }
    }
}

impl<P: Placements, R: Repositories, A: RepositoryReading> ArtefactPlacements
    for ReadablePlacements<P, R, A>
{
    async fn readable(
        &self,
        caller: &Caller,
        digest: &Digest,
    ) -> Result<Vec<Placement>, PlacementsError> {
        let placements = self.placements.of(digest).await?;
        self.under_readable(caller, placements).await
    }
}

impl<P: Placements, R: Repositories, A: RepositoryReading> ArtefactTags
    for ReadablePlacements<P, R, A>
{
    async fn tagged(
        &self,
        caller: &Caller,
        repository: &str,
        tag: &str,
    ) -> Result<Option<Digest>, PlacementsError> {
        let readable = self.readable_authorities(caller).await?;
        let pulled = self.pulled_under(&readable, repository, tag).await?;
        Ok(pulled.map(|pulled| pulled.digest))
    }
}

impl<P: Placements, R: Repositories, A: RepositoryReading> PulledPlacements
    for ReadablePlacements<P, R, A>
{
    async fn pulled(
        &self,
        caller: &Caller,
        repository: &str,
        reference: &str,
    ) -> Result<Option<Pulled>, PlacementsError> {
        let readable = self.readable_authorities(caller).await?;
        self.pulled_under(&readable, repository, reference).await
    }
}

impl<P: Placements, R: Repositories, A: RepositoryReading> ReadablePlacements<P, R, A> {
    /// Where `digest` is held in repositories the caller may read, a Maven release that holds only
    /// its pom included, which no other context has anything to say of.
    pub async fn shown(
        &self,
        caller: &Caller,
        digest: &Digest,
    ) -> Result<Vec<ShownPlacement>, PlacementsError> {
        let mut placements = self.placements.of(digest).await?;
        placements.extend(self.placements.placed_by_pom(digest).await?);
        let mut shown = Vec::new();
        for placement in self.under_readable(caller, placements).await? {
            let repository = self.repository(&placement.repository).await?;
            shown.push(ShownPlacement {
                upstream: repository.and_then(|repository| repository.upstream().cloned()),
                placement,
            });
        }
        Ok(shown)
    }

    async fn under_readable(
        &self,
        caller: &Caller,
        placements: Vec<Placement>,
    ) -> Result<Vec<Placement>, PlacementsError> {
        let readable = self.readable_authorities(caller).await?;
        Ok(placements
            .into_iter()
            .filter(|placement| readable.contains(&placement.authority))
            .collect())
    }

    /// A page of what the repositories the caller may read hold, newest push first, each with
    /// its verdict state, a referrer attached to its image left with it; narrowed by `wanted`,
    /// only those it names. Read across at most [`VERDICT_SCAN_PAGES`] pages, so a page may hold
    /// fewer rows and still name a next.
    pub async fn list(
        &self,
        caller: &Caller,
        query: &ArtefactQuery,
        wanted: Narrowing,
        after: Option<&ListCursor>,
        facts: &ListFacts<
            impl VerdictStates,
            impl UndeterminedCompositions,
            impl SignedArtefacts,
            impl UncomparedComponents,
        >,
    ) -> Result<ArtefactsPage, ListError> {
        let page = self
            .judged_page(caller, query, wanted, after, facts)
            .await?;
        with_uncompared(page, &facts.comparisons).await
    }

    async fn judged_page(
        &self,
        caller: &Caller,
        query: &ArtefactQuery,
        wanted: Narrowing,
        after: Option<&ListCursor>,
        facts: &ListFacts<
            impl VerdictStates,
            impl UndeterminedCompositions,
            impl SignedArtefacts,
            impl UncomparedComponents,
        >,
    ) -> Result<ArtefactsPage, ListError> {
        let readable: Vec<uuid::Uuid> = self
            .readable_authorities(caller)
            .await?
            .into_iter()
            .collect();
        let mut kept = Vec::new();
        let mut pending_left_out = 0;
        let mut after = after.cloned();
        for _ in 0..VERDICT_SCAN_PAGES {
            let (read, has_more) = self.read_page(&readable, query, after.as_ref()).await?;
            let states = verdicts_of(&read, &facts.verdicts).await?;
            let undetermined = undetermined_of(&read, wanted, &facts.compositions).await?;
            let signed = signed_of(&read, wanted, &facts.signatures).await?;
            let last = read.last().map(ListCursor::after);
            for (((listed, verdict), is_undetermined), is_signed) in
                read.into_iter().zip(states).zip(undetermined).zip(signed)
            {
                if listed.referred.is_some() && verdict == Some(VerdictState::Attached) {
                    continue;
                }
                if (wanted.is_composition_undetermined && !is_undetermined)
                    || (wanted.is_signed && !is_signed)
                {
                    continue;
                }
                if wanted.verdict.is_some() && wanted.verdict != verdict.map(VerdictState::as_shown)
                {
                    pending_left_out += usize::from(verdict == Some(VerdictState::Pending));
                    continue;
                }
                let cursor = ListCursor::after(&listed);
                kept.push(JudgedPlacement {
                    listed,
                    verdict,
                    uncompared: 0,
                });
                if kept.len() == ARTEFACTS_PAGE as usize {
                    let is_last_of_all = !has_more && last.as_ref() == Some(&cursor);
                    return Ok(ArtefactsPage {
                        placements: kept,
                        next: (!is_last_of_all).then_some(cursor),
                        pending_left_out,
                    });
                }
            }
            if !has_more {
                return Ok(ArtefactsPage {
                    placements: kept,
                    next: None,
                    pending_left_out,
                });
            }
            after = last;
        }
        Ok(ArtefactsPage {
            placements: kept,
            next: after,
            pending_left_out,
        })
    }

    /// One page of placements under `readable`, and whether more follow.
    async fn read_page(
        &self,
        readable: &[uuid::Uuid],
        query: &ArtefactQuery,
        after: Option<&ListCursor>,
    ) -> Result<(Vec<ListedPlacement>, bool), PlacementsError> {
        let mut read = self
            .placements
            .listed(readable, query, after, ARTEFACTS_PAGE + 1)
            .await?;
        let has_more = read.len() > ARTEFACTS_PAGE as usize;
        read.truncate(ARTEFACTS_PAGE as usize);
        Ok((read, has_more))
    }

    /// The repository kept under the name a placement gives it.
    pub(super) async fn repository(
        &self,
        name: &str,
    ) -> Result<Option<Repository>, PlacementsError> {
        let Ok(name) = name.parse::<RepositoryName>() else {
            return Ok(None);
        };
        self.repositories.find(&name).await.map_err(unreadable)
    }

    /// What a pull of `reference` from `repository` reads, and where, under `readable`.
    async fn pulled_under(
        &self,
        readable: &HashSet<uuid::Uuid>,
        repository: &str,
        reference: &str,
    ) -> Result<Option<Pulled>, PlacementsError> {
        if let Some((digest, placement)) = self.held_in(readable, repository, reference).await? {
            let is_enforced = self.is_enforced(repository).await?;
            return Ok(Some(Pulled {
                digest,
                enforced_in: if is_enforced {
                    vec![placement.clone()]
                } else {
                    Vec::new()
                },
                named: placement,
            }));
        }
        self.pulled_through_members(readable, repository, reference)
            .await
    }

    /// Whether the repository `repository` names enforces policy on every pull.
    async fn is_enforced(&self, repository: &str) -> Result<bool, PlacementsError> {
        let Ok(name) = repository.parse::<RepositoryName>() else {
            return Ok(false);
        };
        let reached = reached(&self.repositories, &name)
            .await
            .map_err(unreadable)?;
        Ok(reached.is_some_and(|repository| repository.is_enforcement_enabled()))
    }

    /// What `reference` names in `repository` itself, where it holds it under `readable`.
    async fn held_in(
        &self,
        readable: &HashSet<uuid::Uuid>,
        repository: &str,
        reference: &str,
    ) -> Result<Option<(Digest, Placement)>, PlacementsError> {
        let digest = match reference.parse::<Digest>() {
            Ok(digest) => digest,
            Err(_) => match self.placements.tagged(repository, reference).await? {
                Some((_, digest)) => digest,
                None => return Ok(None),
            },
        };
        let placement = self
            .placements
            .of(&digest)
            .await?
            .into_iter()
            .find(|placement| {
                placement.repository == repository && readable.contains(&placement.authority)
            });
        Ok(placement.map(|placement| (digest, placement)))
    }

    /// Under a virtual repository under `readable`, what the first of its members under
    /// `readable` holding `reference` holds, in the order a pull resolves through them, named
    /// and authorised as the virtual repository; none under any other name.
    async fn pulled_through_members(
        &self,
        readable: &HashSet<uuid::Uuid>,
        repository: &str,
        reference: &str,
    ) -> Result<Option<Pulled>, PlacementsError> {
        let Ok(name) = repository.parse::<RepositoryName>() else {
            return Ok(None);
        };
        let Some(group) = reached(&self.repositories, &name)
            .await
            .map_err(unreadable)?
        else {
            return Ok(None);
        };
        let authority = group.authority().as_uuid();
        if group.kind() != RepositoryKind::Virtual || !readable.contains(&authority) {
            return Ok(None);
        }
        let mut members = Vec::new();
        for member in group.members() {
            members.extend(
                reached(&self.repositories, member)
                    .await
                    .map_err(unreadable)?,
            );
        }
        for member in ResolutionOrder::new(members).repositories() {
            if !readable.contains(&member.authority().as_uuid()) {
                continue;
            }
            let held = self
                .held_in(readable, &member.name().to_string(), reference)
                .await?;
            if let Some((digest, placement)) = held {
                let named = Placement {
                    repository: repository.to_owned(),
                    authority,
                    ..placement.clone()
                };
                let enforced_in = [
                    (group.is_enforcement_enabled(), named.clone()),
                    (member.is_enforcement_enabled(), placement),
                ]
                .into_iter()
                .filter_map(|(is_enforced, placement)| is_enforced.then_some(placement))
                .collect();
                return Ok(Some(Pulled {
                    digest,
                    named,
                    enforced_in,
                }));
            }
        }
        Ok(None)
    }

    /// The authorities the caller may read, asked once whatever is looked up, so what is unknown
    /// and what is unreadable are told apart by nothing.
    pub(super) async fn readable_authorities(
        &self,
        caller: &Caller,
    ) -> Result<HashSet<uuid::Uuid>, PlacementsError> {
        Ok(self
            .reading
            .readable(caller)
            .await
            .map_err(|error| PlacementsError(Box::new(error)))?
            .into_iter()
            .map(|authority| authority.as_uuid())
            .collect())
    }
}

fn unreadable(error: RepositoriesError) -> PlacementsError {
    PlacementsError(Box::new(error))
}
