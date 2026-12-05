use vauban_identity_contract::{Audit, AuditCode, Authorisation, Decision, PrincipalId};

use super::{
    FreshProof, FreshProofCheck, HeldSession, IdentityStoreError, OwnCredentials,
    OwnCredentialsError, Passkeys, ProofError, RecoveryCodes, SignInThrottle, TotpFactors,
};
use crate::domain::RecoveryCode;

#[derive(Debug, thiserror::Error)]
pub enum RecoveryCodesError {
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    OwnCredentials(#[from] OwnCredentialsError),
    #[error(transparent)]
    Proof(#[from] ProofError),
}

/// Issues the session's principal a new set of recovery codes, shown this once, in place of any
/// before, given a fresh proof of its second factor.
pub async fn issue_recovery_codes(
    codes: &impl RecoveryCodes,
    proofs: &FreshProofCheck<'_, impl TotpFactors, impl Passkeys, impl SignInThrottle>,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    session: &HeldSession,
    proof: FreshProof<'_>,
) -> Result<Vec<RecoveryCode>, RecoveryCodesError> {
    let principal = session.principal.id;
    let decision = own.decide(principal).await?;
    proofs.require(session, proof).await?;
    replace_and_record(codes, &own, &decision, principal).await
}

/// Issues a principal enrolling its first factor its first recovery codes, shown this once.
pub(super) async fn issue_first_recovery_codes(
    codes: &impl RecoveryCodes,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    principal: PrincipalId,
) -> Result<Vec<RecoveryCode>, RecoveryCodesError> {
    let decision = own.decide(principal).await?;
    replace_and_record(codes, &own, &decision, principal).await
}

async fn replace_and_record(
    codes: &impl RecoveryCodes,
    own: &OwnCredentials<'_, impl Authorisation, impl Audit>,
    decision: &Decision,
    principal: PrincipalId,
) -> Result<Vec<RecoveryCode>, RecoveryCodesError> {
    let issued = RecoveryCode::issue();
    let hashes: Vec<_> = issued.iter().map(RecoveryCode::hash).collect();
    codes.replace(principal, &hashes).await?;
    own.record(decision, AuditCode::RecoveryCodesIssued).await;
    Ok(issued)
}

/// How many of the principal's recovery codes are still unused.
pub async fn recovery_codes_left(
    codes: &impl RecoveryCodes,
    principal: PrincipalId,
) -> Result<u64, IdentityStoreError> {
    codes.left(principal).await
}
