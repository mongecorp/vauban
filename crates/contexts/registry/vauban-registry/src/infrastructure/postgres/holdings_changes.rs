use sqlx::PgConnection;
use vauban_outbox::OutboxError;

use crate::contract::{HOLDINGS_CHANGED, HoldingsChanged};

/// Says that a repository began or stopped holding `digest`, in the transaction that made it so.
pub(super) async fn publish_holdings_changed(
    transaction: &mut PgConnection,
    digest: &str,
) -> Result<(), OutboxError> {
    let changed = HoldingsChanged {
        digest: digest.to_owned(),
    };
    vauban_outbox::enqueue(transaction, HOLDINGS_CHANGED, &changed).await
}
