use std::time::SystemTime;

use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Decision, Outcome,
    PrincipalId, Resource,
};

use super::{EnrolledTotp, IdentityStoreError, TotpFactors};
use crate::domain::{NoTotpKey, TotpKeyring, TotpSecret};

/// A TOTP factor awaiting its first code, with the secret shown this once.
#[derive(Debug)]
pub struct TotpEnrolment {
    pub factor: uuid::Uuid,
    pub secret: TotpSecret,
}

#[derive(Debug, thiserror::Error)]
pub enum TotpEnrolmentError {
    #[error(transparent)]
    NoKey(#[from] NoTotpKey),
    /// No factor of the principal's awaits a code by that id.
    #[error("no TOTP factor awaits confirmation by that id")]
    NotAwaiting,
    #[error("the code is not right")]
    WrongCode,
    #[error("the principal holds no TOTP factor by that id")]
    NoSuchFactor,
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
    /// Authorisation refused a principal writing its own credentials, which its rule permits.
    #[error("writing its own second factors was refused")]
    Refused,
}

/// Starts enrolling a TOTP factor: a new secret, kept sealed until its first code confirms it.
pub async fn begin_totp_enrolment(
    factors: &impl TotpFactors,
    keyring: &TotpKeyring,
    principal: PrincipalId,
) -> Result<TotpEnrolment, TotpEnrolmentError> {
    let factor = uuid::Uuid::now_v7();
    let secret = TotpSecret::generate();
    let sealed = keyring.seal(factor, &secret)?;
    factors
        .await_confirmation(principal, factor, &sealed)
        .await?;
    Ok(TotpEnrolment { factor, secret })
}

/// Where a principal's change to its own factors is decided and recorded.
pub struct OwnCredentials<'a, Z, A> {
    pub authorisation: &'a Z,
    pub audit: &'a A,
}

/// Enrols the awaiting factor once a code of its secret proves the authenticator holds it.
pub async fn confirm_totp_enrolment(
    factors: &impl TotpFactors,
    keyring: &TotpKeyring,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    principal: PrincipalId,
    factor: uuid::Uuid,
    code: &str,
    now: SystemTime,
) -> Result<(), TotpEnrolmentError> {
    let sealed = factors
        .awaiting(principal, factor)
        .await?
        .ok_or(TotpEnrolmentError::NotAwaiting)?;
    let secret = keyring
        .open(factor, &sealed)
        .ok_or(TotpEnrolmentError::NotAwaiting)?;
    let step = secret
        .matching_step(code, now, None)
        .ok_or(TotpEnrolmentError::WrongCode)?;
    let decision = writing_its_own(own.authorisation, principal).await?;
    if !factors.confirm(principal, factor, step).await? {
        return Err(TotpEnrolmentError::NotAwaiting);
    }
    record(own.audit, &decision, AuditCode::TotpEnrolled).await;
    Ok(())
}

/// The principal's enrolled TOTP factors.
pub async fn totp_factors(
    factors: &impl TotpFactors,
    principal: PrincipalId,
) -> Result<Vec<EnrolledTotp>, IdentityStoreError> {
    factors.enrolled(principal).await
}

pub async fn remove_totp_factor(
    factors: &impl TotpFactors,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    principal: PrincipalId,
    factor: uuid::Uuid,
) -> Result<(), TotpEnrolmentError> {
    let decision = writing_its_own(own.authorisation, principal).await?;
    if !factors.remove(principal, factor).await? {
        return Err(TotpEnrolmentError::NoSuchFactor);
    }
    record(own.audit, &decision, AuditCode::TotpRemoved).await;
    Ok(())
}

async fn writing_its_own(
    authorisation: &impl Authorisation,
    principal: PrincipalId,
) -> Result<Decision, TotpEnrolmentError> {
    let decision = authorisation
        .check(principal, Action::Write, Resource::principal(principal))
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(TotpEnrolmentError::Refused);
    }
    Ok(decision)
}

/// Records the event about the principal itself; an audit write never fails the action that
/// produced it (VFR-23).
async fn record(audit: &impl Audit, decision: &Decision, code: AuditCode) {
    let event = AuditEvent {
        code,
        artefact: None,
        principal: Some(decision.actor()),
    };
    if let Err(error) = audit.record(decision, event).await {
        tracing::error!(%error, code = code.code(), "an event could not be audited");
    }
}

/// How resealing ended: how many secrets moved to the newest key, and how many no key on the
/// ring opens any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Resealing {
    pub resealed: u64,
    pub unopened: u64,
}

/// Reseals every TOTP secret under the newest key, so an older one can leave the ring.
pub async fn reseal_totp_secrets(
    factors: &impl TotpFactors,
    keyring: &TotpKeyring,
) -> Result<Resealing, IdentityStoreError> {
    let Some(newest) = keyring.newest() else {
        return Ok(Resealing::default());
    };
    let mut resealing = Resealing::default();
    for (factor, was) in factors.sealed_under_another_key(newest).await? {
        let Some(secret) = keyring.open(factor, &was) else {
            resealing.unopened += 1;
            continue;
        };
        let sealed = keyring
            .seal(factor, &secret)
            .expect("a keyring with a newest key seals");
        if factors.reseal(factor, &was, &sealed).await? {
            resealing.resealed += 1;
        }
    }
    Ok(resealing)
}
