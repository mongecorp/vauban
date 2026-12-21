use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Decision, Outcome,
    PrincipalId, Resource,
};

use super::{
    FreshProofRequired, HeldSession, IdentityStoreError, Passkeys, SecondFactorPolicy,
    SecondFactorPolicySwitch, TotpFactors, fresh_session::refuse_unless_fresh,
};

#[derive(Debug, thiserror::Error)]
pub enum SecondFactorPolicyError {
    #[error("only an install administrator may do this")]
    NotAdministrator,
    #[error(transparent)]
    FreshProofRequired(#[from] FreshProofRequired),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// Whether the install requires a second factor of every local principal; only an install
/// administrator may ask.
pub async fn second_factor_policy(
    policy: &impl SecondFactorPolicySwitch,
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<bool, SecondFactorPolicyError> {
    administering(authorisation, caller).await?;
    Ok(policy.is_required().await?)
}

/// Requires a second factor of every local principal, or leaves it to each; only an install
/// administrator may, and a change is audited against that decision.
pub async fn change_second_factor_policy(
    policy: &impl SecondFactorPolicySwitch,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
    is_required: bool,
) -> Result<(), SecondFactorPolicyError> {
    let decision = administering(authorisation, session.principal.id).await?;
    refuse_unless_fresh(session, &decision, audit).await?;
    if !policy.set_required(is_required).await? {
        return Ok(());
    }
    let code = if is_required {
        AuditCode::SecondFactorsRequired
    } else {
        AuditCode::SecondFactorsLeftToEach
    };
    record(audit, &decision, code).await;
    Ok(())
}

/// Requires a second factor of every local principal from install time, as the system's
/// decision, unless anyone has decided the policy already; audited when it decides.
pub async fn require_second_factors_from_install(
    policy: &impl SecondFactorPolicySwitch,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
) -> Result<(), SecondFactorPolicyError> {
    let decision = authorisation
        .check(PrincipalId::SYSTEM, Action::SetPolicy, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(SecondFactorPolicyError::NotAdministrator);
    }
    if policy.require_unless_decided().await? {
        record(audit, &decision, AuditCode::SecondFactorsRequired).await;
    }
    Ok(())
}

async fn record(audit: &impl Audit, decision: &Decision, code: AuditCode) {
    let event = AuditEvent {
        code,
        artefact: None,
        principal: None,
        waiver: None,
        token: None,
        package: None,
        tag: None,
        version: None,
    };
    if let Err(error) = audit.record(decision, event).await {
        tracing::error!(%error, code = code.code(), "a second-factor policy change could not be audited");
    }
}

async fn administering(
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<Decision, SecondFactorPolicyError> {
    let decision = authorisation
        .check(caller, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(SecondFactorPolicyError::NotAdministrator);
    }
    Ok(decision)
}

/// Whether removing the factor would leave its principal none while the install requires one.
pub(super) async fn is_last_required_factor(
    policy: &impl SecondFactorPolicy,
    factors: &impl TotpFactors,
    passkeys: &impl Passkeys,
    principal: PrincipalId,
    factor: uuid::Uuid,
) -> Result<bool, IdentityStoreError> {
    if !policy.is_required().await? {
        return Ok(false);
    }
    let totp = factors
        .enrolled(principal)
        .await?
        .into_iter()
        .map(|held| held.id);
    let passkeys = passkeys
        .enrolled(principal)
        .await?
        .into_iter()
        .map(|held| held.id);
    let held: Vec<uuid::Uuid> = totp.chain(passkeys).collect();
    Ok(held == [factor])
}
