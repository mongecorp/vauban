use std::collections::BTreeSet;

use super::port::{ReachedRepositories, RepositoryNamesError};
use crate::domain::AuthoredRule;

/// The names some of `rules` is disabled for that no declared repository is reached by, once each: the
/// rules hold there all the same.
pub async fn undeclared_among(
    repositories: &impl ReachedRepositories,
    rules: &[AuthoredRule],
) -> Result<Vec<String>, RepositoryNamesError> {
    let named: BTreeSet<&String> = rules.iter().flat_map(|rule| &rule.disabled_for).collect();
    let mut undeclared = Vec::new();
    for name in named {
        if repositories.authority_of(name).await?.is_none() {
            undeclared.push(name.clone());
        }
    }
    Ok(undeclared)
}
