//! Where an artefact is held, filtered to what the caller may read; a tag resolved likewise; and
//! what the registry holds, listed likewise.

use std::collections::HashSet;

use vauban_identity_contract::Caller;
use vauban_storage::contract::Digest;

use super::port::{
    ArtefactQuery, ListCursor, ListedPlacement, Placements, Repositories, RepositoriesError,
    RepositoryReading,
};
use crate::contract::{ArtefactPlacements, Placement, PlacementsError};
use crate::domain::{RepositoryKind, RepositoryName, ResolutionOrder};

/// How many placements a page of the artefacts list holds.
pub const ARTEFACTS_PAGE: u32 = 50;

/// A page of the artefacts list, and where the next one starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtefactsPage {
    pub placements: Vec<ListedPlacement>,
    /// Present while a further page holds anything.
    pub next: Option<ListCursor>,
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
        let readable = self.readable_authorities(caller).await?;
        Ok(placements
            .into_iter()
            .filter(|placement| readable.contains(&placement.authority))
            .collect())
    }
}

impl<P: Placements, R: Repositories, A: RepositoryReading> ReadablePlacements<P, R, A> {
    /// The digest `tag` points at in `repository`; none alike for an unknown tag and one in a
    /// repository the caller may not read.
    pub async fn resolve(
        &self,
        caller: &Caller,
        repository: &str,
        tag: &str,
    ) -> Result<Option<Digest>, PlacementsError> {
        let tagged = match self.placements.tagged(repository, tag).await? {
            Some(tagged) => Some(tagged),
            None => self.tagged_through_members(repository, tag).await?,
        };
        let readable = self.readable_authorities(caller).await?;
        Ok(tagged
            .filter(|(authority, _)| readable.contains(authority))
            .map(|(_, digest)| digest))
    }

    /// A page of what the repositories the caller may read hold, newest push first.
    pub async fn list(
        &self,
        caller: &Caller,
        query: &ArtefactQuery,
        after: Option<&ListCursor>,
    ) -> Result<ArtefactsPage, PlacementsError> {
        let readable: Vec<uuid::Uuid> = self
            .readable_authorities(caller)
            .await?
            .into_iter()
            .collect();
        let mut placements = self
            .placements
            .listed(&readable, query, after, ARTEFACTS_PAGE + 1)
            .await?;
        let has_more = placements.len() > ARTEFACTS_PAGE as usize;
        placements.truncate(ARTEFACTS_PAGE as usize);
        let next = has_more
            .then(|| placements.last().map(ListCursor::after))
            .flatten();
        Ok(ArtefactsPage { placements, next })
    }

    /// Under a virtual repository, what its members tag so, in the order a pull resolves
    /// through them, read on the virtual repository's authority; none under any other name.
    async fn tagged_through_members(
        &self,
        repository: &str,
        tag: &str,
    ) -> Result<Option<(uuid::Uuid, Digest)>, PlacementsError> {
        let Ok(name) = repository.parse::<RepositoryName>() else {
            return Ok(None);
        };
        let Some(group) = self.repositories.find(&name).await.map_err(unreadable)? else {
            return Ok(None);
        };
        if group.kind() != RepositoryKind::Virtual {
            return Ok(None);
        }
        let mut members = Vec::new();
        for member in group.members() {
            members.extend(self.repositories.find(member).await.map_err(unreadable)?);
        }
        for member in ResolutionOrder::new(members).repositories() {
            let tagged = self
                .placements
                .tagged(&member.name().to_string(), tag)
                .await?;
            if let Some((_, digest)) = tagged {
                return Ok(Some((group.authority().as_uuid(), digest)));
            }
        }
        Ok(None)
    }

    /// The authorities the caller may read, asked once whatever is looked up, so what is unknown
    /// and what is unreadable are told apart by nothing.
    async fn readable_authorities(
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
