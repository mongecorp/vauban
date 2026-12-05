use std::time::SystemTime;

use vauban_identity_contract::{Audit, Authorisation, PrincipalId};

use super::passkey_enrolment::{begin_registration, enrol_answered_passkey};
use super::recovery_codes::issue_first_recovery_codes;
use super::second_step::{complete, waiting_principal};
use super::totp_enrolment::await_first_code;
use super::{
    IdentityStoreError, OwnCredentials, PasskeyCeremonies, PasskeyCeremony, PasskeyEnrolmentError,
    Passkeys, PendingSessions, RecoveryCodes, RecoveryCodesError, SecondStepError, SecondStepProof,
    Sessions, SignInThrottle, SignedIn, SignedInPrincipal, TotpEnrolment, TotpEnrolmentError,
    TotpFactors, confirm_totp_enrolment, held_factor_kinds, read_pending_session,
};
use crate::domain::{
    CreationChallengeResponse, RecoveryCode, RegisterPublicKeyCredential, SessionSecret,
    TotpKeyring,
};

/// The first code of a factor a pending session enrols, as it arrived.
pub struct DueTotpConfirmation<'a> {
    pub pending: &'a SessionSecret,
    pub factor: uuid::Uuid,
    pub code: &'a str,
    pub now: SystemTime,
}

#[derive(Debug, thiserror::Error)]
pub enum DueEnrolmentError {
    /// The principal holds a factor, which the pending session must prove instead.
    #[error("the principal holds a second factor already")]
    FactorHeld,
    #[error(transparent)]
    SecondStep(#[from] SecondStepError),
    #[error(transparent)]
    Totp(#[from] TotpEnrolmentError),
    #[error(transparent)]
    Passkey(#[from] PasskeyEnrolmentError),
    #[error(transparent)]
    RecoveryCodes(#[from] RecoveryCodesError),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
}

/// The session an enrolment completed, and the first recovery codes issued with it.
pub struct EnrolledSession {
    pub signed_in: SignedIn,
    pub recovery_codes: Vec<RecoveryCode>,
}

/// Starts enrolling a TOTP factor for the principal a pending session waits for, which must hold
/// no factor yet; answers that principal with the factor.
pub async fn begin_due_totp_enrolment(
    pending: &impl PendingSessions,
    factors: &impl TotpFactors,
    passkeys: &impl Passkeys,
    keyring: &TotpKeyring,
    secret: &SessionSecret,
) -> Result<(SignedInPrincipal, TotpEnrolment), DueEnrolmentError> {
    let principal = read_pending_session(pending, secret)
        .await?
        .ok_or(SecondStepError::NotPending)?;
    holding_none(factors, passkeys, principal.id).await?;
    let enrolment = await_first_code(factors, keyring, principal.id).await?;
    Ok((principal, enrolment))
}

/// Enrols the awaiting factor with its first code, which completes the pending session: it ends,
/// a session under a new secret opens, and the first recovery codes are issued. The code is
/// throttled as the second step is.
#[allow(clippy::too_many_arguments)]
pub async fn complete_with_totp_enrolment(
    pending: &impl PendingSessions,
    sessions: &impl Sessions,
    factors: &impl TotpFactors,
    passkeys: &impl Passkeys,
    codes: &impl RecoveryCodes,
    keyring: &TotpKeyring,
    throttle: &impl SignInThrottle,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    confirmation: DueTotpConfirmation<'_>,
) -> Result<EnrolledSession, DueEnrolmentError> {
    let principal = waiting_principal(pending, throttle, confirmation.pending).await?;
    holding_none(factors, passkeys, principal.id).await?;
    confirm_totp_enrolment(
        factors,
        keyring,
        own,
        principal.id,
        confirmation.factor,
        confirmation.code,
        confirmation.now,
    )
    .await?;
    let recovery_codes = issue_first_recovery_codes(codes, own, principal.id).await?;
    let signed_in = complete(
        pending,
        sessions,
        throttle,
        confirmation.pending,
        principal,
        SecondStepProof::Factor,
    )
    .await?;
    Ok(EnrolledSession {
        signed_in,
        recovery_codes,
    })
}

/// Begins registering a passkey for the principal a pending session waits for, which must hold no
/// factor yet; the registration is kept for that pending session alone.
pub async fn begin_due_passkey_enrolment(
    pending: &impl PendingSessions,
    factors: &impl TotpFactors,
    passkeys: &impl Passkeys,
    ceremony: PasskeyCeremony<'_, impl PasskeyCeremonies>,
    secret: &SessionSecret,
) -> Result<CreationChallengeResponse, DueEnrolmentError> {
    let relying_party = ceremony
        .relying_party
        .ok_or(PasskeyEnrolmentError::Unavailable)?;
    let principal = read_pending_session(pending, secret)
        .await?
        .ok_or(SecondStepError::NotPending)?;
    holding_none(factors, passkeys, principal.id).await?;
    Ok(begin_registration(relying_party, ceremony, passkeys, &principal).await?)
}

/// Enrols the passkey that answers the pending session's registration, which completes the
/// session: it ends, a session under a new secret opens, and the first recovery codes are
/// issued. Throttled as the second step is.
#[allow(clippy::too_many_arguments)]
pub async fn complete_with_passkey_enrolment(
    pending: &impl PendingSessions,
    sessions: &impl Sessions,
    factors: &impl TotpFactors,
    passkeys: &impl Passkeys,
    codes: &impl RecoveryCodes,
    ceremony: PasskeyCeremony<'_, impl PasskeyCeremonies>,
    throttle: &impl SignInThrottle,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    secret: &SessionSecret,
    credential: &RegisterPublicKeyCredential,
) -> Result<EnrolledSession, DueEnrolmentError> {
    let principal = waiting_principal(pending, throttle, secret).await?;
    holding_none(factors, passkeys, principal.id).await?;
    enrol_answered_passkey(ceremony, passkeys, own, principal.id, credential).await?;
    let recovery_codes = issue_first_recovery_codes(codes, own, principal.id).await?;
    let signed_in = complete(
        pending,
        sessions,
        throttle,
        secret,
        principal,
        SecondStepProof::Factor,
    )
    .await?;
    Ok(EnrolledSession {
        signed_in,
        recovery_codes,
    })
}

async fn holding_none(
    factors: &impl TotpFactors,
    passkeys: &impl Passkeys,
    principal: PrincipalId,
) -> Result<(), DueEnrolmentError> {
    if held_factor_kinds(factors, passkeys, principal)
        .await?
        .holds_any()
    {
        return Err(DueEnrolmentError::FactorHeld);
    }
    Ok(())
}
