use vauban_identity_contract::{Audit, AuditCode, Authorisation, PrincipalId};

use super::{IdentityStoreError, OwnCredentials, OwnCredentialsError, RecoveryCodes};
use crate::domain::RecoveryCode;

#[derive(Debug, thiserror::Error)]
pub enum RecoveryCodesError {
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    OwnCredentials(#[from] OwnCredentialsError),
}

/// Issues the principal a new set of recovery codes, shown this once, in place of any before.
pub async fn issue_recovery_codes(
    codes: &impl RecoveryCodes,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    principal: PrincipalId,
) -> Result<Vec<RecoveryCode>, RecoveryCodesError> {
    let decision = own.decide(principal).await?;
    let issued = RecoveryCode::issue();
    let hashes: Vec<_> = issued.iter().map(RecoveryCode::hash).collect();
    codes.replace(principal, &hashes).await?;
    own.record(&decision, AuditCode::RecoveryCodesIssued).await;
    Ok(issued)
}

/// How many of the principal's recovery codes are still unused.
pub async fn recovery_codes_left(
    codes: &impl RecoveryCodes,
    principal: PrincipalId,
) -> Result<u64, IdentityStoreError> {
    codes.left(principal).await
}
