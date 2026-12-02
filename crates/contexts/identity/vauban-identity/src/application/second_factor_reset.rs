use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Outcome, PrincipalId,
    Resource,
};

use super::{IdentityStoreError, Principals, SecondFactorReset};
use crate::domain::PrincipalName;

#[derive(Debug, thiserror::Error)]
pub enum ResetError {
    #[error("only an install administrator may reset a principal's second factors")]
    NotAdministrator,
    #[error("no principal of that name")]
    NoSuchPrincipal,
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// An administrator resets the named principal's second factors, which ends its sessions.
pub async fn reset_second_factors(
    principals: &impl Principals,
    resets: &impl SecondFactorReset,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    caller: PrincipalId,
    name: &str,
) -> Result<(), ResetError> {
    let decision = authorisation
        .check(caller, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(ResetError::NotAdministrator);
    }
    let name: PrincipalName = name.parse().map_err(|_| ResetError::NoSuchPrincipal)?;
    let principal = principals
        .named(&name)
        .await?
        .ok_or(ResetError::NoSuchPrincipal)?;
    resets.reset(principal).await?;
    let event = AuditEvent {
        code: AuditCode::SecondFactorsReset,
        artefact: None,
        principal: Some(principal),
    };
    if let Err(error) = audit.record(&decision, event).await {
        tracing::error!(%error, "a second-factor reset could not be audited");
    }
    Ok(())
}
