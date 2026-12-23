use vauban_identity_contract::{Audit, AuditCode, Authorisation, PrincipalId};

use super::recovery_codes::hashes_of;
use super::second_factor_policy::is_last_required_factor;
use super::{
    EnrolledAs, Enrolment, EnrolmentOutcome, FreshProof, FreshProofCheck, HeldSession,
    IdentityStoreError, OwnCredentials, OwnCredentialsError, PasskeyCeremonies,
    PasskeyCeremonyKind, Passkeys, ProofError, SecondFactorPolicy, SignInThrottle,
    SignedInPrincipal, TotpFactors,
};
use crate::domain::{
    CreationChallengeResponse, FactorName, PASSKEY_CEREMONY_LIFETIME, PasskeyRefused,
    PasskeyRegistration, PasskeyRelyingParty, RecoveryCode, RegisterPublicKeyCredential,
    SessionHash,
};

/// Where a session's passkey ceremonies are verified and kept: the relying party, if the install
/// has a public URL, and the ceremonies in flight.
pub struct PasskeyCeremony<'a, C> {
    pub relying_party: Option<&'a PasskeyRelyingParty>,
    pub ceremonies: &'a C,
    pub session: &'a SessionHash,
}

#[derive(Debug, thiserror::Error)]
pub enum PasskeyEnrolmentError {
    /// The install has no public URL to serve passkeys under.
    #[error("passkeys are unavailable without a public URL")]
    Unavailable,
    /// The session has no registration in flight: never begun, answered, or past its time.
    #[error("no passkey registration is in flight")]
    NoCeremony,
    #[error(transparent)]
    Refused(#[from] PasskeyRefused),
    /// Another principal, or this one, already holds the credential.
    #[error("the passkey is already enrolled")]
    AlreadyHeld,
    #[error("the principal holds another second factor, and this one was to be its first")]
    AnotherHeld,
    #[error("the principal holds no passkey by that id")]
    NoSuchPasskey,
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

fn state_error(error: serde_json::Error) -> IdentityStoreError {
    IdentityStoreError(format!("a passkey ceremony cannot be kept: {error}"))
}

/// Begins registering a passkey for the session's principal, given a fresh proof of any factor
/// it holds, excluding the passkeys it holds already.
pub async fn begin_passkey_enrolment<P: Passkeys>(
    ceremony: PasskeyCeremony<'_, impl PasskeyCeremonies>,
    proofs: &FreshProofCheck<'_, impl TotpFactors, P, impl SignInThrottle>,
    session: &HeldSession,
    proof: FreshProof<'_>,
) -> Result<CreationChallengeResponse, PasskeyEnrolmentError> {
    let relying_party = ceremony
        .relying_party
        .ok_or(PasskeyEnrolmentError::Unavailable)?;
    proofs.require(session, proof).await?;
    begin_registration(relying_party, ceremony, proofs.passkeys, &session.principal).await
}

/// Begins registering a passkey for the principal, excluding the passkeys it holds already; the
/// registration is kept for the ceremony's session.
pub(super) async fn begin_registration(
    relying_party: &PasskeyRelyingParty,
    ceremony: PasskeyCeremony<'_, impl PasskeyCeremonies>,
    passkeys: &impl Passkeys,
    principal: &SignedInPrincipal,
) -> Result<CreationChallengeResponse, PasskeyEnrolmentError> {
    let holding = passkeys
        .enrolled(principal.id)
        .await?
        .into_iter()
        .map(|held| held.passkey.cred_id().clone())
        .collect();
    let (options, state) = relying_party.begin_registration(
        principal.id.as_uuid(),
        &principal.name.to_string(),
        holding,
    )?;
    let state = serde_json::to_value(&state).map_err(state_error)?;
    ceremony
        .ceremonies
        .begin(
            ceremony.session,
            principal.id,
            PasskeyCeremonyKind::Registration,
            &state,
        )
        .await?;
    Ok(options)
}

/// The passkey a principal enrolled, and the recovery codes issued with a first factor.
pub struct EnrolledPasskey {
    pub id: uuid::Uuid,
    pub recovery_codes: Option<Vec<RecoveryCode>>,
}

/// Enrols for the principal the passkey that answers the ceremony session's registration in
/// flight, which it uses up; audited.
pub async fn enrol_answered_passkey(
    ceremony: PasskeyCeremony<'_, impl PasskeyCeremonies>,
    passkeys: &impl Passkeys,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    principal: PrincipalId,
    credential: &RegisterPublicKeyCredential,
    enrolled_as: EnrolledAs,
) -> Result<EnrolledPasskey, PasskeyEnrolmentError> {
    let relying_party = ceremony
        .relying_party
        .ok_or(PasskeyEnrolmentError::Unavailable)?;
    let held = ceremony
        .ceremonies
        .take(
            ceremony.session,
            principal,
            PasskeyCeremonyKind::Registration,
        )
        .await?
        .filter(|held| held.age < PASSKEY_CEREMONY_LIFETIME)
        .ok_or(PasskeyEnrolmentError::NoCeremony)?;
    let state: PasskeyRegistration = serde_json::from_value(held.state).map_err(state_error)?;
    let decision = own.decide(principal).await?;
    let passkey = relying_party.finish_registration(credential, &state)?;
    let id = uuid::Uuid::now_v7();
    let codes = RecoveryCode::issue();
    let enrolment = Enrolment {
        principal,
        factor: id,
        enrolled_as,
        first_codes: &hashes_of(&codes),
    };
    let recovery_codes = match passkeys.add(&enrolment, &passkey).await? {
        EnrolmentOutcome::First => Some(codes),
        EnrolmentOutcome::Further => None,
        EnrolmentOutcome::AnotherHeld => return Err(PasskeyEnrolmentError::AnotherHeld),
        EnrolmentOutcome::Refused => return Err(PasskeyEnrolmentError::AlreadyHeld),
    };
    own.record(&decision, AuditCode::PasskeyEnrolled).await;
    if recovery_codes.is_some() {
        own.record(&decision, AuditCode::RecoveryCodesIssued).await;
    }
    Ok(EnrolledPasskey { id, recovery_codes })
}

/// Removes one of the session's principal's passkeys, given a fresh proof of its second factor;
/// never its last factor while the install requires one.
pub async fn remove_passkey<P: Passkeys>(
    proofs: &FreshProofCheck<'_, impl TotpFactors, P, impl SignInThrottle>,
    policy: &impl SecondFactorPolicy,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    session: &HeldSession,
    proof: FreshProof<'_>,
    passkey: uuid::Uuid,
) -> Result<(), PasskeyEnrolmentError> {
    let principal = session.principal.id;
    let decision = own.decide(principal).await?;
    if is_last_required_factor(policy, proofs.factors, proofs.passkeys, principal, passkey).await? {
        return Err(PasskeyEnrolmentError::LastFactor);
    }
    proofs.require(session, proof).await?;
    if !proofs.passkeys.remove(principal, passkey).await? {
        return Err(PasskeyEnrolmentError::NoSuchPasskey);
    }
    own.record(&decision, AuditCode::PasskeyRemoved).await;
    Ok(())
}

/// Names one of the principal's passkeys.
pub async fn rename_passkey(
    passkeys: &impl Passkeys,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    principal: PrincipalId,
    passkey: uuid::Uuid,
    name: &FactorName,
) -> Result<(), PasskeyEnrolmentError> {
    let decision = own.decide(principal).await?;
    if !passkeys.rename(principal, passkey, name).await? {
        return Err(PasskeyEnrolmentError::NoSuchPasskey);
    }
    own.record(&decision, AuditCode::PasskeyRenamed).await;
    Ok(())
}

/// Closes the passkey ceremonies past their five minutes.
pub async fn close_ended_passkey_ceremonies(
    ceremonies: &impl PasskeyCeremonies,
) -> Result<u64, IdentityStoreError> {
    ceremonies.close_older_than(PASSKEY_CEREMONY_LIFETIME).await
}
