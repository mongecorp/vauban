use uuid::Uuid;
use vauban_storage::contract::Digest;

use crate::application::port::{Claiming, SignedSupply, SignedSupplyError, StandIn};

/// No signed SBOM stands in for a composition Vauban could not read.
pub struct NothingSupplied;

impl SignedSupply for NothingSupplied {
    async fn stand_in(
        &self,
        _: &Digest,
        _: Uuid,
        _: Claiming,
    ) -> Result<Option<StandIn>, SignedSupplyError> {
        Ok(None)
    }
}
