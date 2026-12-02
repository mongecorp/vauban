use std::time::{Duration, SystemTime};

use vauban_identity_contract::{Audit, AuditCode, Authorisation, PrincipalId};

use super::{
    IdentityStoreError, OwnCredentials, OwnCredentialsError, PendingSessions, RecoveryCodes,
    Sessions, SignInThrottle, SignedIn, SignedInPrincipal, TotpFactors,
};
use crate::domain::{
    NAME_POLICY, PENDING_SESSION_LIFETIME, RecoveryCode, SessionSecret, ThrottleKey, TotpKeyring,
};

/// A second step as it arrived: the pending session's secret, and the code typed.
pub struct TotpAttempt<'a> {
    pub pending: &'a SessionSecret,
    pub code: &'a str,
    pub now: SystemTime,
}

/// A recovery code as it arrived, with the pending session's secret.
pub struct RecoveryAttempt<'a> {
    pub pending: &'a SessionSecret,
    pub code: &'a str,
}

#[derive(Debug, thiserror::Error)]
pub enum SecondStepError {
    /// No session is pending: never opened, completed, or past its five minutes.
    #[error("no sign-in is waiting for a second factor")]
    NotPending,
    /// The same refusal for a wrong code, a replayed one, and a factor whose key is gone.
    #[error("the code is not right")]
    Refused,
    /// Too many attempts on the principal; the pending session has ended.
    #[error("too many attempts; try again in {} seconds", .0.as_secs())]
    Throttled(Duration),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    OwnCredentials(#[from] OwnCredentialsError),
}

/// The principal a live pending session waits for; one past its five minutes is closed and none.
pub async fn read_pending_session(
    pending: &impl PendingSessions,
    secret: &SessionSecret,
) -> Result<Option<SignedInPrincipal>, IdentityStoreError> {
    let hash = secret.hash();
    let Some(held) = pending.find(&hash).await? else {
        return Ok(None);
    };
    if held.age >= PENDING_SESSION_LIFETIME {
        pending.close(&hash).await?;
        return Ok(None);
    }
    Ok(Some(held.principal))
}

/// Completes a pending session with a TOTP code: the pending one ends, and a session under a new
/// secret opens. The step is throttled per principal as sign-in is per name.
pub async fn complete_with_totp(
    pending: &impl PendingSessions,
    sessions: &impl Sessions,
    factors: &impl TotpFactors,
    keyring: &TotpKeyring,
    throttle: &impl SignInThrottle,
    attempt: TotpAttempt<'_>,
) -> Result<SignedIn, SecondStepError> {
    let principal = waiting_principal(pending, throttle, attempt.pending).await?;
    if !is_proven_by_totp(factors, keyring, principal.id, attempt.code, attempt.now).await? {
        return Err(SecondStepError::Refused);
    }
    complete(pending, sessions, throttle, attempt.pending, principal).await
}

/// Completes a pending session with one of the principal's recovery codes, which is then used
/// up; throttled with the TOTP step.
pub async fn complete_with_recovery_code(
    pending: &impl PendingSessions,
    sessions: &impl Sessions,
    codes: &impl RecoveryCodes,
    throttle: &impl SignInThrottle,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    attempt: RecoveryAttempt<'_>,
) -> Result<SignedIn, SecondStepError> {
    let principal = waiting_principal(pending, throttle, attempt.pending).await?;
    let code = RecoveryCode::from_typed(attempt.code).ok_or(SecondStepError::Refused)?;
    let decision = own.decide(principal.id).await?;
    if !codes.take(principal.id, &code.hash()).await? {
        return Err(SecondStepError::Refused);
    }
    own.record(&decision, AuditCode::RecoveryCodeUsed).await;
    complete(pending, sessions, throttle, attempt.pending, principal).await
}

/// The principal the pending session waits for, once the throttle lets this attempt through;
/// a throttled attempt ends the pending session.
async fn waiting_principal(
    pending: &impl PendingSessions,
    throttle: &impl SignInThrottle,
    secret: &SessionSecret,
) -> Result<SignedInPrincipal, SecondStepError> {
    let principal = read_pending_session(pending, secret)
        .await?
        .ok_or(SecondStepError::NotPending)?;
    let key = ThrottleKey::for_second_step_of(principal.id.as_uuid());
    if let Some(wait) = throttle.attempt(&key, &NAME_POLICY).await? {
        pending.close(&secret.hash()).await?;
        return Err(SecondStepError::Throttled(wait));
    }
    Ok(principal)
}

/// Ends the pending session and opens one under a new secret.
async fn complete(
    pending: &impl PendingSessions,
    sessions: &impl Sessions,
    throttle: &impl SignInThrottle,
    secret: &SessionSecret,
    principal: SignedInPrincipal,
) -> Result<SignedIn, SecondStepError> {
    throttle
        .forgive(&ThrottleKey::for_second_step_of(principal.id.as_uuid()))
        .await?;
    pending.close(&secret.hash()).await?;
    let secret = SessionSecret::generate();
    sessions
        .open_after_second_step(&secret.hash(), principal.id)
        .await?;
    Ok(SignedIn { secret, principal })
}

/// Whether the code is one of the principal's factors' for a step not used yet; that step is
/// then used.
pub(super) async fn is_proven_by_totp(
    factors: &impl TotpFactors,
    keyring: &TotpKeyring,
    principal: PrincipalId,
    code: &str,
    now: SystemTime,
) -> Result<bool, IdentityStoreError> {
    for factor in factors.enrolled(principal).await? {
        let Some(secret) = keyring.open(factor.id, &factor.secret) else {
            continue;
        };
        let Some(step) = secret.matching_step(code, now, factor.last_used) else {
            continue;
        };
        if factors.use_step(factor.id, step).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Closes the pending sessions past their five minutes.
pub async fn close_ended_pending_sessions(
    pending: &impl PendingSessions,
) -> Result<u64, IdentityStoreError> {
    pending.close_older_than(PENDING_SESSION_LIFETIME).await
}
