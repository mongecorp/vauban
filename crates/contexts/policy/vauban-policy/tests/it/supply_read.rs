use vauban_composition::contract::{ReadModelError, SupplyReading};
use vauban_storage::contract::Digest;

/// Composition has read everything pushed.
pub struct SupplyRead;

impl SupplyReading for SupplyRead {
    async fn is_any_unread(&self, _: &[Digest]) -> Result<bool, ReadModelError> {
        Ok(false)
    }
}
