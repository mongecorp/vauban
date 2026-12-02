use std::time::{Duration, SystemTime};

use super::{
    IdentityStoreError, PendingSessions, Sessions, SignInThrottle, SignedIn, SignedInPrincipal,
    TotpFactors,
};
use crate::domain::{
    NAME_POLICY, PENDING_SESSION_LIFETIME, SessionSecret, ThrottleKey, TotpKeyring,
};

/// A second step as it arrived: the pending session's secret, and the code typed.
pub struct TotpAttempt<'a> {
    pub pending: &'a SessionSecret,
    pub code: &'a str,
    pub now: SystemTime,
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
    let principal = read_pending_session(pending, attempt.pending)
        .await?
        .ok_or(SecondStepError::NotPending)?;
    let key = ThrottleKey::for_second_step_of(principal.id.as_uuid());
    if let Some(wait) = throttle.attempt(&key, &NAME_POLICY).await? {
        pending.close(&attempt.pending.hash()).await?;
        return Err(SecondStepError::Throttled(wait));
    }
    if !is_proven_by_totp(factors, keyring, &principal, &attempt).await? {
        return Err(SecondStepError::Refused);
    }
    throttle.forgive(&key).await?;
    pending.close(&attempt.pending.hash()).await?;
    let secret = SessionSecret::generate();
    sessions.open(&secret.hash(), principal.id).await?;
    Ok(SignedIn { secret, principal })
}

/// Whether the code is one of the principal's factors' for a step not used yet; that step is
/// then used.
async fn is_proven_by_totp(
    factors: &impl TotpFactors,
    keyring: &TotpKeyring,
    principal: &SignedInPrincipal,
    attempt: &TotpAttempt<'_>,
) -> Result<bool, IdentityStoreError> {
    for factor in factors.enrolled(principal.id).await? {
        let Some(secret) = keyring.open(factor.id, &factor.secret) else {
            continue;
        };
        let Some(step) = secret.matching_step(attempt.code, attempt.now, factor.last_used) else {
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
