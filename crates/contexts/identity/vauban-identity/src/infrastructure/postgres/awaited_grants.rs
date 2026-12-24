//! What the declaration grants to names no account in use holds, given as soon as one does.

use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;
use vauban_identity_contract::PrincipalId;

use super::store_error;
use crate::application::{Arrival, IdentityStoreError};

/// Held shared by whoever starts using an account, and alone while a repository's grants are
/// declared, so that each sees what the other did.
const ARRIVALS: i64 = 0x7661_7562_616e_0004;

/// Waits for the arrivals under way, and has the next ones wait for `transaction` to end.
pub(super) async fn hold_arrivals(
    transaction: &mut PgConnection,
) -> Result<(), IdentityStoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ARRIVALS)
        .execute(transaction)
        .await
        .map_err(store_error)?;
    Ok(())
}

/// Gives the principal, whose account `transaction` brings into use, what awaited its name, and ends
/// `transaction`.
pub(super) async fn arrived(
    mut transaction: Transaction<'_, Postgres>,
    principal: Uuid,
) -> Result<Arrival, IdentityStoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(ARRIVALS)
        .execute(&mut *transaction)
        .await
        .map_err(store_error)?;
    let received = sqlx::query!(
        "WITH received AS (
             DELETE FROM awaited_grant
             WHERE principal_name = (SELECT name FROM principal WHERE id = $1)
             RETURNING action, repository
         )
         INSERT INTO permission_grant (principal_id, action, repository)
         SELECT $1, action, repository FROM received
         ON CONFLICT (principal_id, action, COALESCE(repository, '00000000-0000-0000-0000-000000000000'))
         DO NOTHING",
        principal
    )
    .execute(&mut *transaction)
    .await
    .map_err(store_error)?;
    transaction.commit().await.map_err(store_error)?;
    Ok(Arrival {
        principal: PrincipalId::from_uuid(principal),
        has_received_grants: received.rows_affected() > 0,
    })
}
