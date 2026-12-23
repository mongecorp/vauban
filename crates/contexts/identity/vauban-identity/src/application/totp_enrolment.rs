use std::time::SystemTime;

use vauban_identity_contract::{Audit, AuditCode, Authorisation, PrincipalId};

use super::recovery_codes::hashes_of;
use super::second_factor_policy::is_last_required_factor;
use super::{
    EnrolledAs, EnrolledTotp, Enrolment, EnrolmentOutcome, FreshProof, FreshProofCheck,
    HeldSession, IdentityStoreError, OwnCredentials, OwnCredentialsError, Passkeys, ProofError,
    SecondFactorPolicy, SignInThrottle, TotpFactors,
};
use crate::domain::{FactorName, NoTotpKey, RecoveryCode, TotpKeyring, TotpSecret};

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
    #[error("the principal holds another second factor, and this one was to be its first")]
    AnotherHeld,
    #[error("the principal holds no TOTP factor by that id")]
    NoSuchFactor,
    /// The install requires a second factor, and this is the principal's last.
    #[error("the principal's last second factor cannot be removed while one is required")]
    LastFactor,
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    OwnCredentials(#[from] OwnCredentialsError),
    #[error(transparent)]
    Proof(#[from] ProofError),
}

/// Starts enrolling a TOTP factor for the session's principal, given a fresh proof of any factor
/// it holds: a new secret, kept sealed until its first code confirms it.
pub async fn begin_totp_enrolment<F: TotpFactors>(
    proofs: &FreshProofCheck<'_, F, impl Passkeys, impl SignInThrottle>,
    session: &HeldSession,
    proof: FreshProof<'_>,
) -> Result<TotpEnrolment, TotpEnrolmentError> {
    proofs.require(session, proof).await?;
    await_first_code(proofs.factors, proofs.keyring, session.principal.id).await
}

/// Keeps a new factor for the principal, its secret sealed, until its first code confirms it.
pub(super) async fn await_first_code(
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

/// The first code of the TOTP factor a principal awaits, as it arrived.
pub struct TotpConfirmation<'a> {
    pub principal: PrincipalId,
    pub factor: uuid::Uuid,
    pub code: &'a str,
    pub now: SystemTime,
}

/// Enrols the awaiting factor once a code of its secret proves the authenticator holds it; answers
/// the recovery codes issued with a first factor.
pub async fn confirm_totp_enrolment(
    factors: &impl TotpFactors,
    keyring: &TotpKeyring,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    confirmation: TotpConfirmation<'_>,
    enrolled_as: EnrolledAs,
) -> Result<Option<Vec<RecoveryCode>>, TotpEnrolmentError> {
    let TotpConfirmation {
        principal,
        factor,
        code,
        now,
    } = confirmation;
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
    let decision = own.decide(principal).await?;
    let codes = RecoveryCode::issue();
    let enrolment = Enrolment {
        principal,
        factor,
        enrolled_as,
        first_codes: &hashes_of(&codes),
    };
    let outcome = factors.confirm(&enrolment, step).await?;
    let issued = match outcome {
        EnrolmentOutcome::First => Some(codes),
        EnrolmentOutcome::Further => None,
        EnrolmentOutcome::AnotherHeld => return Err(TotpEnrolmentError::AnotherHeld),
        EnrolmentOutcome::Refused => return Err(TotpEnrolmentError::NotAwaiting),
    };
    own.record(&decision, AuditCode::TotpEnrolled).await;
    if issued.is_some() {
        own.record(&decision, AuditCode::RecoveryCodesIssued).await;
    }
    Ok(issued)
}

/// The principal's enrolled TOTP factors.
pub async fn totp_factors(
    factors: &impl TotpFactors,
    principal: PrincipalId,
) -> Result<Vec<EnrolledTotp>, IdentityStoreError> {
    factors.enrolled(principal).await
}

/// Removes one of the session's principal's factors, given a fresh proof of its second factor;
/// never its last while the install requires one.
pub async fn remove_totp_factor<F: TotpFactors>(
    proofs: &FreshProofCheck<'_, F, impl Passkeys, impl SignInThrottle>,
    policy: &impl SecondFactorPolicy,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    session: &HeldSession,
    proof: FreshProof<'_>,
    factor: uuid::Uuid,
) -> Result<(), TotpEnrolmentError> {
    let principal = session.principal.id;
    let decision = own.decide(principal).await?;
    if is_last_required_factor(policy, proofs.factors, proofs.passkeys, principal, factor).await? {
        return Err(TotpEnrolmentError::LastFactor);
    }
    proofs.require(session, proof).await?;
    if !proofs.factors.remove(principal, factor).await? {
        return Err(TotpEnrolmentError::NoSuchFactor);
    }
    own.record(&decision, AuditCode::TotpRemoved).await;
    Ok(())
}

/// Names one of the principal's TOTP factors.
pub async fn rename_totp_factor(
    factors: &impl TotpFactors,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    principal: PrincipalId,
    factor: uuid::Uuid,
    name: &FactorName,
) -> Result<(), TotpEnrolmentError> {
    let decision = own.decide(principal).await?;
    if !factors.rename(principal, factor, name).await? {
        return Err(TotpEnrolmentError::NoSuchFactor);
    }
    own.record(&decision, AuditCode::TotpRenamed).await;
    Ok(())
}

/// How resealing ended: how many secrets moved to the newest key, and how many no key on the
/// ring opens any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Resealing {
    pub resealed: u64,
    pub unopened: u64,
}

/// Reseals every TOTP secret under the newest key, so an older one can leave the ring.
pub async fn reseal_totp_factors(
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
