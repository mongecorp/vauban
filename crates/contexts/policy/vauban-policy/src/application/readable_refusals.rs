use std::collections::{BTreeMap, HashMap};

use vauban_identity_contract::Caller;

use super::port::{RepositoryNames, RepositoryNamesError, WaiverAccess, WaiverAccessError};

/// What a preview refused in each repository, as its reader may be told it: by name where they
/// may read the repository, counted together where they may not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadableRefusals {
    pub named: Vec<(String, u64)>,
    /// How many repositories the reader may not read refused anything, and how many artefacts.
    pub elsewhere: Option<(u64, u64)>,
}

#[derive(Debug, thiserror::Error)]
pub enum RefusalsUnreadable {
    #[error(transparent)]
    Names(#[from] RepositoryNamesError),
    #[error(transparent)]
    Access(#[from] WaiverAccessError),
}

/// `refused` by declared repository, named only where `caller` may read the repository; one
/// not declared any more is counted with those it may not read.
pub async fn readable_refusals(
    repositories: &impl RepositoryNames,
    access: &impl WaiverAccess,
    caller: &Caller,
    refused: BTreeMap<String, u64>,
) -> Result<ReadableRefusals, RefusalsUnreadable> {
    let declared: HashMap<String, uuid::Uuid> = repositories
        .declared()
        .await?
        .into_iter()
        .map(|(id, name)| (name, id))
        .collect();
    let authorities: Vec<_> = refused
        .keys()
        .map(|name| declared.get(name).copied())
        .collect();
    let known: Vec<_> = authorities.iter().flatten().copied().collect();
    let readable = access.readable_among(caller, &known).await?;
    let mut refusals = ReadableRefusals::default();
    let (mut repositories_elsewhere, mut artefacts_elsewhere) = (0, 0);
    for ((name, artefacts), authority) in refused.into_iter().zip(authorities) {
        if authority.is_some_and(|authority| readable.contains(&authority)) {
            refusals.named.push((name, artefacts));
        } else {
            repositories_elsewhere += 1;
            artefacts_elsewhere += artefacts;
        }
    }
    refusals.elsewhere =
        (repositories_elsewhere > 0).then_some((repositories_elsewhere, artefacts_elsewhere));
    Ok(refusals)
}
