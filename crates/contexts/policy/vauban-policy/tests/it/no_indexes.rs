use vauban_registry::contract::{ListingIndexes, PlacementsError};
use vauban_storage::contract::Digest;

/// No repository holds an index listing anything.
pub struct NoIndexes;

impl ListingIndexes for NoIndexes {
    async fn listing(
        &self,
        asked: &[(String, String)],
    ) -> Result<Vec<Vec<Digest>>, PlacementsError> {
        Ok(vec![Vec::new(); asked.len()])
    }

    async fn listed_by(&self, _: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(Vec::new())
    }
}
