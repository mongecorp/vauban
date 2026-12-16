//! Who wrote a rule, as a person reads it: kept by principal id, shown by the name they sign in
//! with.

use std::collections::HashMap;

use vauban_identity_contract::{IdentityError, PrincipalId, PrincipalNames};

use crate::domain::{AuthoredRule, Policy};

/// How the policy's text names an author whose principal was removed.
const REMOVED_PRINCIPAL: &str = "a removed principal";

/// What the authors of some rules are called now, by the id each rule keeps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthorNames(HashMap<String, Option<String>>);

impl AuthorNames {
    /// The name `author` signs in with; an author that is no principal id, as written; none for
    /// a principal that was removed.
    pub fn of(&self, author: &str) -> Option<String> {
        self.0
            .get(author)
            .cloned()
            .unwrap_or_else(|| Some(author.to_owned()))
    }

    /// `policy` as text, each author by name, a removed principal said as such.
    pub fn text_of(&self, policy: &Policy) -> String {
        let shown = self
            .0
            .iter()
            .map(|(author, name)| {
                let name = name.clone().unwrap_or_else(|| REMOVED_PRINCIPAL.to_owned());
                (author.clone(), name)
            })
            .collect();
        policy.with_authors_named(&shown).to_text()
    }
}

/// Who last changed each of `rules`, as kept.
pub fn authors_of(rules: &[AuthoredRule]) -> impl Iterator<Item = &str> {
    rules.iter().map(|rule| rule.author.as_str())
}

/// What those of `authors` that are principals are called now.
pub async fn author_names<'a>(
    names: &impl PrincipalNames,
    authors: impl IntoIterator<Item = &'a str>,
) -> Result<AuthorNames, IdentityError> {
    let principals: Vec<PrincipalId> = authors
        .into_iter()
        .filter_map(|author| author.parse().ok().map(PrincipalId::from_uuid))
        .collect();
    let named = names.names(&principals).await?;
    Ok(AuthorNames(
        principals
            .into_iter()
            .map(|principal| {
                let name = named.get(&principal).cloned();
                (principal.as_uuid().to_string(), name)
            })
            .collect(),
    ))
}
