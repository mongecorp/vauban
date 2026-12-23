//! Enrolling a factor and, with a principal's first, its recovery codes, in one transaction.

use sqlx::PgConnection;

use super::recovery_codes::replace_codes;
use super::store_error;
use crate::application::{EnrolledAs, Enrolment, EnrolmentOutcome, IdentityStoreError};

/// How the enrolment ends if its factor is kept. The principal is held until the transaction
/// ends, so its factors are enrolled one at a time.
pub(super) async fn foreseen(
    transaction: &mut PgConnection,
    enrolment: &Enrolment<'_>,
) -> Result<EnrolmentOutcome, IdentityStoreError> {
    let principal = enrolment.principal.as_uuid();
    sqlx::query!(
        "SELECT id FROM principal WHERE id = $1 FOR UPDATE",
        principal
    )
    .fetch_optional(&mut *transaction)
    .await
    .map_err(store_error)?;
    let holds_any = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM totp_factor
                           WHERE principal_id = $1 AND enrolled_at IS NOT NULL)
               OR EXISTS (SELECT 1 FROM passkey WHERE principal_id = $1) AS "holds_any!""#,
        principal
    )
    .fetch_one(&mut *transaction)
    .await
    .map_err(store_error)?;
    Ok(match (holds_any, enrolment.enrolled_as) {
        (false, _) => EnrolmentOutcome::First,
        (true, EnrolledAs::Any) => EnrolmentOutcome::Further,
        (true, EnrolledAs::First) => EnrolmentOutcome::AnotherHeld,
    })
}

/// Keeps the recovery codes that come with a first factor.
pub(super) async fn keep_first_codes(
    transaction: &mut PgConnection,
    enrolment: &Enrolment<'_>,
    outcome: EnrolmentOutcome,
) -> Result<(), IdentityStoreError> {
    if outcome != EnrolmentOutcome::First {
        return Ok(());
    }
    replace_codes(transaction, enrolment.principal, enrolment.first_codes).await
}
