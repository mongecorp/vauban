//! Where an artefact is held, filtered to what the caller may read, and a tag resolved likewise.

use std::collections::HashSet;

use vauban_identity_contract::Caller;
use vauban_storage::contract::Digest;

use super::port::{Placements, RepositoryReading};
use crate::contract::{ArtefactPlacements, Placement, PlacementsError};

pub struct ReadablePlacements<P, A> {
    placements: P,
    reading: A,
}

impl<P, A> ReadablePlacements<P, A> {
    pub fn new(placements: P, reading: A) -> Self {
        Self {
            placements,
            reading,
        }
    }
}

impl<P: Placements, A: RepositoryReading> ArtefactPlacements for ReadablePlacements<P, A> {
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

impl<P: Placements, A: RepositoryReading> ReadablePlacements<P, A> {
    /// The digest `tag` points at in `repository`; none alike for an unknown tag and one in a
    /// repository the caller may not read.
    pub async fn resolve(
        &self,
        caller: &Caller,
        repository: &str,
        tag: &str,
    ) -> Result<Option<Digest>, PlacementsError> {
        let tagged = self.placements.tagged(repository, tag).await?;
        let readable = self.readable_authorities(caller).await?;
        Ok(tagged
            .filter(|(authority, _)| readable.contains(authority))
            .map(|(_, digest)| digest))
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
