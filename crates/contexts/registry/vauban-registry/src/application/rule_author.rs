//! Who set the rule a refusal names, as a person reads it.

use vauban_identity_contract::{IdentityError, PrincipalId, PrincipalNames};

/// The name `author` signs in with now; an author that is no principal id, as written; none for a
/// principal that was removed.
pub async fn rule_author_name(
    names: &impl PrincipalNames,
    author: &str,
) -> Result<Option<String>, IdentityError> {
    let Ok(id) = author.parse() else {
        return Ok(Some(author.to_owned()));
    };
    let principal = PrincipalId::from_uuid(id);
    Ok(names.names(&[principal]).await?.remove(&principal))
}
