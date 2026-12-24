use vauban_identity_contract::{
    Action, Authorisation, AuthorisationError, Outcome, PrincipalId, Resource,
};

use super::{IdentityStoreError, ListedPrincipal, PrincipalDirectory};

/// However many principals an install holds, a page names at most this many.
pub const PRINCIPALS_PAGE: usize = 100;

#[derive(Debug, thiserror::Error)]
pub enum PrincipalListingError {
    #[error("only an install administrator may list the principals")]
    NotAdministrator,
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// One page of the install's principals, and the name the next one starts after.
#[derive(Debug, PartialEq, Eq)]
pub struct PrincipalPage {
    pub principals: Vec<ListedPrincipal>,
    pub next_after: Option<String>,
}

/// The page of principals named after `after`, for an install administrator only.
pub async fn list_principals(
    directory: &impl PrincipalDirectory,
    authorisation: &impl Authorisation,
    caller: PrincipalId,
    after: Option<&str>,
    is_ended_only: bool,
) -> Result<PrincipalPage, PrincipalListingError> {
    let decision = authorisation
        .check(caller, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(PrincipalListingError::NotAdministrator);
    }
    let mut principals = directory
        .listed_after(after, is_ended_only, PRINCIPALS_PAGE + 1)
        .await?;
    let next_after = (principals.len() > PRINCIPALS_PAGE).then(|| {
        principals.truncate(PRINCIPALS_PAGE);
        principals[PRINCIPALS_PAGE - 1].name.to_string()
    });
    Ok(PrincipalPage {
        principals,
        next_after,
    })
}
