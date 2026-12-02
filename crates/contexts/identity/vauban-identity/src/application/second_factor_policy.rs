use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Decision, Outcome,
    PrincipalId, Resource,
};

use super::{IdentityStoreError, SecondFactorPolicySwitch};

#[derive(Debug, thiserror::Error)]
pub enum SecondFactorPolicyError {
    #[error("only an install administrator may do this")]
    NotAdministrator,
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
    caller: PrincipalId,
    is_required: bool,
) -> Result<(), SecondFactorPolicyError> {
    let decision = administering(authorisation, caller).await?;
    if !policy.set_required(is_required).await? {
        return Ok(());
    }
    let code = if is_required {
        AuditCode::SecondFactorsRequired
    } else {
        AuditCode::SecondFactorsLeftToEach
    };
    let event = AuditEvent {
        code,
        artefact: None,
        principal: None,
    };
    if let Err(error) = audit.record(&decision, event).await {
        tracing::error!(%error, code = code.code(), "a second-factor policy change could not be audited");
    }
    Ok(())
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
