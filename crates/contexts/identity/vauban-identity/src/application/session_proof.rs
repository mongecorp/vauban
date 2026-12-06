use core::net::IpAddr;
use std::time::{Duration, SystemTime};

use vauban_identity_contract::{Audit, AuditCode, Authorisation};

use super::second_step::is_proven_by_totp;
use super::{
    HeldSession, IdentityStoreError, OwnCredentials, OwnCredentialsError, Passwords, PasswordsBusy,
    Principals, Sessions, SignInThrottle, TotpFactors,
};
use crate::domain::{
    ADDRESS_POLICY, LONGEST_PASSWORD, NAME_POLICY, Password, SessionHash, ThrottleKey, TotpKeyring,
};

/// Where a session proof is checked: the principal's password and TOTP factors, the keyring
/// that opens their secrets, the throttle, and the session marked proven.
pub struct SessionProofCheck<'a, S, U, W, F, T> {
    pub sessions: &'a S,
    pub principals: &'a U,
    pub passwords: &'a W,
    pub factors: &'a F,
    pub keyring: &'a TotpKeyring,
    pub throttle: &'a T,
}

/// What a principal offers to prove its session afresh.
pub enum SessionProof<'a> {
    /// Offered by a principal holding no second factor.
    Password(&'a Password),
    TotpCode(&'a str),
}

/// The session being proven, and the client proving it.
pub struct ProvingSession<'a> {
    pub session: &'a HeldSession,
    pub hash: &'a SessionHash,
    pub address: IpAddr,
    pub now: SystemTime,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionProofError {
    /// The same refusal for a wrong proof and a proof the principal may not give.
    #[error("the proof is not right")]
    Refused,
    #[error("too many attempts; try again in {} seconds", .0.as_secs())]
    Throttled(Duration),
    #[error("every password check is in use")]
    Busy,
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    OwnCredentials(#[from] OwnCredentialsError),
}

impl From<PasswordsBusy> for SessionProofError {
    fn from(_: PasswordsBusy) -> Self {
        Self::Busy
    }
}

/// Proves the session afresh, so the next five minutes need no further proof (SAD VADR-035);
/// a password is throttled as sign-in is, a code as the second step is.
pub async fn prove_session<S, U, W, F, T>(
    check: SessionProofCheck<'_, S, U, W, F, T>,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    proving: ProvingSession<'_>,
    proof: SessionProof<'_>,
) -> Result<(), SessionProofError>
where
    S: Sessions,
    U: Principals,
    W: Passwords,
    F: TotpFactors,
    T: SignInThrottle,
{
    let decision = own.decide(proving.session.principal.id).await?;
    let proven = match proof {
        SessionProof::Password(password) => is_proven_by_password(&check, &proving, password).await,
        SessionProof::TotpCode(code) => is_proven_by_code(&check, &proving, code).await,
    };
    match proven {
        Ok(Some(code)) => {
            check.sessions.mark_proven(proving.hash).await?;
            own.record(&decision, code).await;
            Ok(())
        }
        Ok(None) | Err(SessionProofError::Refused) => {
            own.record(&decision, AuditCode::SessionProofRefused).await;
            Err(SessionProofError::Refused)
        }
        Err(error) => Err(error),
    }
}

async fn is_proven_by_password<S, U: Principals, W: Passwords, F, T: SignInThrottle>(
    check: &SessionProofCheck<'_, S, U, W, F, T>,
    proving: &ProvingSession<'_>,
    password: &Password,
) -> Result<Option<AuditCode>, SessionProofError> {
    let throttle = check.throttle;
    let name = &proving.session.principal.name;
    let name_key = ThrottleKey::for_name(&name.to_string());
    let address_key = ThrottleKey::for_address(proving.address);
    if let Some(wait) = throttle.attempt(&name_key, &NAME_POLICY).await? {
        return Err(SessionProofError::Throttled(wait));
    }
    if let Some(wait) = throttle.attempt(&address_key, &ADDRESS_POLICY).await? {
        throttle.refund(&name_key).await?;
        return Err(SessionProofError::Throttled(wait));
    }
    if proving.session.held_factors.holds_any() || password.expose().len() > LONGEST_PASSWORD {
        return Ok(None);
    }
    let credential = check.principals.credential(name).await?;
    let stored = credential.as_ref().map(|held| &held.password);
    let verified = check.passwords.verify(password, stored).await;
    if verified.is_err() {
        throttle.refund(&name_key).await?;
        throttle.refund(&address_key).await?;
    }
    if !verified? {
        return Ok(None);
    }
    throttle.forgive(&name_key).await?;
    throttle.refund(&address_key).await?;
    Ok(Some(AuditCode::SessionProvenByPassword))
}

async fn is_proven_by_code<S, U, W, F: TotpFactors, T: SignInThrottle>(
    check: &SessionProofCheck<'_, S, U, W, F, T>,
    proving: &ProvingSession<'_>,
    code: &str,
) -> Result<Option<AuditCode>, SessionProofError> {
    let principal = proving.session.principal.id;
    let key = ThrottleKey::for_second_step_of(principal.as_uuid());
    if let Some(wait) = check.throttle.attempt(&key, &NAME_POLICY).await? {
        return Err(SessionProofError::Throttled(wait));
    }
    if !is_proven_by_totp(check.factors, check.keyring, principal, code, proving.now).await? {
        return Ok(None);
    }
    check.throttle.forgive(&key).await?;
    Ok(Some(AuditCode::SessionProvenByTotp))
}
