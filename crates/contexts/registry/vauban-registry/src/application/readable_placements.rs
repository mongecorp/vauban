//! Where an artefact is held, filtered to what the caller may read, and a tag resolved likewise.

use vauban_identity_contract::Caller;
use vauban_storage::contract::Digest;

use super::port::{Placements, RepositoryReading};
use crate::contract::{ArtefactPlacements, Placement, PlacementsError};
use crate::domain::RepositoryId;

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
        let mut readable = Vec::new();
        for placement in self.placements.of(digest).await? {
            if self.may_read(caller, placement.authority).await? {
                readable.push(placement);
            }
        }
        Ok(readable)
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
        let Some((authority, digest)) = self.placements.tagged(repository, tag).await? else {
            return Ok(None);
        };
        Ok(self.may_read(caller, authority).await?.then_some(digest))
    }

    async fn may_read(
        &self,
        caller: &Caller,
        authority: uuid::Uuid,
    ) -> Result<bool, PlacementsError> {
        self.reading
            .may_read(caller, RepositoryId::from_uuid(authority))
            .await
            .map_err(|error| PlacementsError(Box::new(error)))
    }
}
