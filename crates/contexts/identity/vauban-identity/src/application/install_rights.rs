use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, PrincipalId, Resource,
};

use super::{Grants, IdentityStoreError, InstallGrantChange, InstallGrantChanges, Principals};
use crate::domain::PrincipalName;

/// The service accounts among `names`, each once, in order: only a person holds a right on the
/// install.
pub async fn service_accounts_among(
    principals: &impl Principals,
    names: &[String],
) -> Result<Vec<String>, IdentityStoreError> {
    let mut services = Vec::new();
    for name in names {
        let Ok(principal) = name.parse::<PrincipalName>() else {
            continue;
        };
        if principals.service_named(&principal).await?.is_some() && !services.contains(name) {
            services.push(name.clone());
        }
    }
    Ok(services)
}

/// Makes the install's grants a declaration gave exactly those `declared`, each change audited
/// under the decision `authorisation` makes for the declaration's actor. Answers what changed,
/// and the names no active person holds, which are given nothing.
pub async fn declare_install_grants(
    grants: &impl Grants,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    declared: &[(Action, String)],
) -> Result<InstallGrantChanges, IdentityStoreError> {
    let changes = grants.declare_install(declared).await?;
    for change in &changes.given {
        record(authorisation, audit, AuditCode::InstallRightGiven, change).await;
    }
    for change in &changes.taken_back {
        record(
            authorisation,
            audit,
            AuditCode::InstallRightTakenBack,
            change,
        )
        .await;
    }
    Ok(changes)
}

/// Records `change`; an audit write never fails the declaration.
async fn record(
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    code: AuditCode,
    change: &InstallGrantChange,
) {
    let decision = match authorisation
        .check(PrincipalId::SYSTEM, change.action, Resource::install())
        .await
    {
        Ok(decision) => decision,
        Err(error) => {
            tracing::error!(%error, code = code.code(), "a change to the install's rights could not be audited");
            return;
        }
    };
    let event = AuditEvent {
        code,
        artefact: None,
        principal: Some(change.principal),
        waiver: None,
        token: None,
        package: None,
        tag: None,
        version: None,
    };
    if let Err(error) = audit.record(&decision, event).await {
        tracing::error!(%error, code = code.code(), "a change to the install's rights could not be audited");
    }
}
