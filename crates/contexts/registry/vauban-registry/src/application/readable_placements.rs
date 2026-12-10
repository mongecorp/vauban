//! Where an artefact is held, filtered to what the caller may read, and a tag resolved likewise.

use std::collections::HashSet;

use vauban_identity_contract::Caller;
use vauban_storage::contract::Digest;

use super::port::{Placements, Repositories, RepositoriesError, RepositoryReading};
use crate::contract::{ArtefactPlacements, Placement, PlacementsError};
use crate::domain::{RepositoryKind, RepositoryName, ResolutionOrder};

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
