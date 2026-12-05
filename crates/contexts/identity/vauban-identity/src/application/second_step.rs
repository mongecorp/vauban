use std::time::{Duration, SystemTime};

use vauban_identity_contract::{Audit, AuditCode, Authorisation, PrincipalId};

use super::{
    IdentityStoreError, OwnCredentials, OwnCredentialsError, PasskeyCeremonies, PasskeyCeremony,
    PasskeyCeremonyKind, Passkeys, PendingSessions, ReEnrolment, RecoveryCodes, SecondStepProof,
    Sessions, SignInThrottle, SignedIn, SignedInPrincipal, TotpFactors,
};
use crate::domain::{
    NAME_POLICY, PASSKEY_CEREMONY_LIFETIME, PENDING_SESSION_LIFETIME, PasskeyAuthentication,
    PublicKeyCredential, RecoveryCode, RequestChallengeResponse, SessionHash, SessionSecret,
    ThrottleKey, TotpKeyring,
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

/// A session begun with a recovery code, inviting its principal to enrol again.
pub struct RecoveredSession {
    pub signed_in: SignedIn,
    pub re_enrolment: ReEnrolment,
}

/// A passkey's answer to the pending session's challenge.
pub struct PasskeyAttempt<'a> {
    pub pending: &'a SessionSecret,
    pub credential: &'a PublicKeyCredential,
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
    /// The install has no public URL to serve passkeys under.
    #[error("passkeys are unavailable without a public URL")]
    PasskeysUnavailable,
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
    complete(
        pending,
        sessions,
        throttle,
        attempt.pending,
        principal,
        SecondStepProof::Factor,
    )
    .await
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
) -> Result<RecoveredSession, SecondStepError> {
    let principal = waiting_principal(pending, throttle, attempt.pending).await?;
    let code = RecoveryCode::from_typed(attempt.code).ok_or(SecondStepError::Refused)?;
    let decision = own.decide(principal.id).await?;
    if !codes.take(principal.id, &code.hash()).await? {
        return Err(SecondStepError::Refused);
    }
    own.record(&decision, AuditCode::RecoveryCodeUsed).await;
    let id = principal.id;
    let signed_in = complete(
        pending,
        sessions,
        throttle,
        attempt.pending,
        principal,
        SecondStepProof::RecoveryCode,
    )
    .await?;
    let re_enrolment = ReEnrolment {
        recovery_codes_left: codes.left(id).await?,
    };
    Ok(RecoveredSession {
        signed_in,
        re_enrolment,
    })
}

/// Challenges the principal a pending session waits for to prove one of its passkeys; the
/// challenge is kept for that pending session alone.
pub async fn challenge_with_passkey(
    pending: &impl PendingSessions,
    passkeys: &impl Passkeys,
    ceremony: PasskeyCeremony<'_, impl PasskeyCeremonies>,
    secret: &SessionSecret,
) -> Result<RequestChallengeResponse, SecondStepError> {
    let principal = read_pending_session(pending, secret)
        .await?
        .ok_or(SecondStepError::NotPending)?;
    challenge(passkeys, ceremony, principal.id).await
}

/// Completes a pending session with a passkey's answer to its challenge; throttled with the TOTP
/// step, and refused as a wrong code is.
pub async fn complete_with_passkey(
    pending: &impl PendingSessions,
    sessions: &impl Sessions,
    passkeys: &impl Passkeys,
    ceremony: PasskeyCeremony<'_, impl PasskeyCeremonies>,
    throttle: &impl SignInThrottle,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    attempt: PasskeyAttempt<'_>,
) -> Result<SignedIn, SecondStepError> {
    let principal = waiting_principal(pending, throttle, attempt.pending).await?;
    if !is_proven_by_passkey(passkeys, ceremony, own, principal.id, attempt.credential).await? {
        return Err(SecondStepError::Refused);
    }
    complete(
        pending,
        sessions,
        throttle,
        attempt.pending,
        principal,
        SecondStepProof::Factor,
    )
    .await
}

/// Begins a challenge to the principal's passkeys, kept for the ceremony's session.
pub(super) async fn challenge(
    passkeys: &impl Passkeys,
    ceremony: PasskeyCeremony<'_, impl PasskeyCeremonies>,
    principal: PrincipalId,
) -> Result<RequestChallengeResponse, SecondStepError> {
    let relying_party = ceremony
        .relying_party
        .ok_or(SecondStepError::PasskeysUnavailable)?;
    let held: Vec<_> = passkeys
        .enrolled(principal)
        .await?
        .into_iter()
        .map(|held| held.passkey)
        .collect();
    if held.is_empty() {
        return Err(SecondStepError::Refused);
    }
    let (options, state) = relying_party
        .begin_authentication(&held)
        .map_err(|_| SecondStepError::Refused)?;
    let state = serde_json::to_value(&state).map_err(|error| {
        IdentityStoreError(format!("a passkey ceremony cannot be kept: {error}"))
    })?;
    ceremony
        .ceremonies
        .begin(
            ceremony.session,
            principal,
            PasskeyCeremonyKind::Authentication,
            &state,
        )
        .await?;
    Ok(options)
}

/// Whether the credential answers the challenge kept for the ceremony's session with one of the
/// principal's passkeys, its counter moved on; the challenge is used up, and the passkey's use
/// recorded and audited.
pub(super) async fn is_proven_by_passkey(
    passkeys: &impl Passkeys,
    ceremony: PasskeyCeremony<'_, impl PasskeyCeremonies>,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    principal: PrincipalId,
    credential: &PublicKeyCredential,
) -> Result<bool, SecondStepError> {
    let relying_party = ceremony
        .relying_party
        .ok_or(SecondStepError::PasskeysUnavailable)?;
    let Some(state) = taken_challenge(ceremony.ceremonies, ceremony.session, principal).await?
    else {
        return Ok(false);
    };
    let Ok(result) = relying_party.finish_authentication(credential, &state) else {
        return Ok(false);
    };
    let decision = own.decide(principal).await?;
    for mut held in passkeys.enrolled(principal).await? {
        if held.passkey.cred_id() != result.cred_id() {
            continue;
        }
        held.passkey.update_credential(&result);
        if !passkeys
            .record_use(held.id, &held.passkey, result.counter())
            .await?
        {
            return Ok(false);
        }
        own.record(&decision, AuditCode::PasskeyUsed).await;
        return Ok(true);
    }
    Ok(false)
}

/// The session's challenge for the principal, used up, unless it is past its five minutes.
async fn taken_challenge(
    ceremonies: &impl PasskeyCeremonies,
    session: &SessionHash,
    principal: PrincipalId,
) -> Result<Option<PasskeyAuthentication>, IdentityStoreError> {
    let Some(held) = ceremonies
        .take(session, principal, PasskeyCeremonyKind::Authentication)
        .await?
        .filter(|held| held.age < PASSKEY_CEREMONY_LIFETIME)
    else {
        return Ok(None);
    };
    serde_json::from_value(held.state)
        .map(Some)
        .map_err(|error| {
            IdentityStoreError(format!("a kept passkey challenge is invalid: {error}"))
        })
}

/// The principal the pending session waits for, once the throttle lets this attempt through;
/// a throttled attempt ends the pending session.
pub(super) async fn waiting_principal(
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
pub(super) async fn complete(
    pending: &impl PendingSessions,
    sessions: &impl Sessions,
    throttle: &impl SignInThrottle,
    secret: &SessionSecret,
    principal: SignedInPrincipal,
    proof: SecondStepProof,
) -> Result<SignedIn, SecondStepError> {
    throttle
        .forgive(&ThrottleKey::for_second_step_of(principal.id.as_uuid()))
        .await?;
    pending.close(&secret.hash()).await?;
    let secret = SessionSecret::generate();
    sessions
        .open_after_second_step(&secret.hash(), principal.id, proof)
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
