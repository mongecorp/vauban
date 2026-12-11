use std::collections::HashSet;

use uuid::Uuid;
use vauban_identity_contract::Caller;
use vauban_intel::contract::ArtefactFindings;

use super::port::{RepositoryNames, WaiverAccess, WaiverRegister};
use crate::domain::{RegisteredWaiver, WaiverScope};

/// A registered waiver as its caller may see it: the repository it was granted in, by name, and
/// whether the caller may take it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleWaiver {
    pub registered: RegisteredWaiver,
    /// `None` for an authority the registry no longer declares.
    pub repository: Option<String>,
    pub may_revoke: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error("no declared repository is named `{0}`")]
    UnknownRepository(String),
    #[error("the caller may not waive in that repository")]
    NotWaivable,
    #[error("what a waiver of that scope would suppress is not counted yet")]
    NotCounted,
    #[error("the waiver register is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RegisterError {
    RegisterError::Unavailable(Box::new(error))
}

/// Every registered waiver on an authority the caller may read; the others leave no trace.
pub async fn readable_waivers(
    register: &impl WaiverRegister,
    access: &impl WaiverAccess,
    names: &impl RepositoryNames,
    caller: &Caller,
) -> Result<Vec<VisibleWaiver>, RegisterError> {
    let declared = names.declared().await.map_err(unavailable)?;
    let mut readable = Vec::new();
    for registered in register.register().await.map_err(unavailable)? {
        if let Some(visible) = visible(access, &declared, caller, registered).await? {
            readable.push(visible);
        }
    }
    Ok(readable)
}

/// The registered waiver `id`, if `caller` may read its repository.
pub async fn readable_waiver(
    register: &impl WaiverRegister,
    access: &impl WaiverAccess,
    names: &impl RepositoryNames,
    caller: &Caller,
    id: Uuid,
) -> Result<Option<VisibleWaiver>, RegisterError> {
    let Some(registered) = register.registered(id).await.map_err(unavailable)? else {
        return Ok(None);
    };
    let declared = names.declared().await.map_err(unavailable)?;
    visible(access, &declared, caller, registered).await
}

async fn visible(
    access: &impl WaiverAccess,
    declared: &[(Uuid, String)],
    caller: &Caller,
    registered: RegisteredWaiver,
) -> Result<Option<VisibleWaiver>, RegisterError> {
    let authority = registered.waiver.authority;
    if !access
        .may_read(caller, authority)
        .await
        .map_err(unavailable)?
    {
        return Ok(None);
    }
    let may_revoke = registered.ended.is_none()
        && access
            .may_waive(caller, authority)
            .await
            .map_err(unavailable)?;
    Ok(Some(VisibleWaiver {
        repository: name_of(declared, authority),
        registered,
        may_revoke,
    }))
}

/// The declared repositories the caller may waive in, by name.
pub async fn waivable_repositories(
    access: &impl WaiverAccess,
    names: &impl RepositoryNames,
    caller: &Caller,
) -> Result<Vec<String>, RegisterError> {
    let reached: HashSet<Uuid> = access
        .waivable(caller)
        .await
        .map_err(unavailable)?
        .into_iter()
        .collect();
    let mut waivable: Vec<String> = names
        .declared()
        .await
        .map_err(unavailable)?
        .into_iter()
        .filter(|(authority, _)| reached.contains(authority))
        .map(|(_, name)| name)
        .collect();
    waivable.sort();
    Ok(waivable)
}

/// The authority of the declared repository `name`.
pub async fn authority_named(
    names: &impl RepositoryNames,
    name: &str,
) -> Result<Uuid, RegisterError> {
    names
        .declared()
        .await
        .map_err(unavailable)?
        .into_iter()
        .find(|(_, declared)| declared == name)
        .map(|(authority, _)| authority)
        .ok_or_else(|| RegisterError::UnknownRepository(name.to_owned()))
}

/// How many findings a waiver of `advisory` within `scope` would suppress, asked by someone who
/// may waive in the repository it would be granted in. Counted for a finding or an artefact; a
/// broader scope waits for a read across artefacts.
pub async fn suppressed_findings(
    findings: &impl ArtefactFindings,
    access: &impl WaiverAccess,
    caller: &Caller,
    authority: Uuid,
    advisory: &str,
    scope: &WaiverScope,
) -> Result<usize, RegisterError> {
    if !access
        .may_waive(caller, authority)
        .await
        .map_err(unavailable)?
    {
        return Err(RegisterError::NotWaivable);
    }
    let (artefact, component) = match scope {
        WaiverScope::Finding {
            artefact,
            component,
        } => (artefact, Some(component)),
        WaiverScope::Artefact { artefact } => (artefact, None),
        WaiverScope::Repository { .. } | WaiverScope::Component { .. } => {
            return Err(RegisterError::NotCounted);
        }
    };
    let found = findings.of(artefact).await.map_err(unavailable)?;
    Ok(found
        .iter()
        .filter(|finding| finding.advisory == advisory)
        .filter(|finding| component.is_none_or(|component| &finding.component == component))
        .count())
}

fn name_of(declared: &[(Uuid, String)], authority: Uuid) -> Option<String> {
    declared
        .iter()
        .find(|(declared, _)| *declared == authority)
        .map(|(_, name)| name.clone())
}
