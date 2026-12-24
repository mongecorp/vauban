use std::collections::BTreeMap;

use serde::Deserialize;
use vauban_identity_contract::Action;

use super::{InvalidPrincipalGroup, PrincipalGroups};

/// Who may do what on each repository, by the repository's name and by principal name, as a
/// declaration of its own beside the repositories.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessDeclaration {
    groups: PrincipalGroups,
    repositories: BTreeMap<String, Vec<(Action, Vec<String>)>>,
}

#[derive(Debug, thiserror::Error)]
pub enum InvalidAccess {
    #[error("the access declaration cannot be read: {0}")]
    Unreadable(#[from] serde_json::Error),
    #[error("the access declaration cannot be read: {0}")]
    Group(#[from] InvalidPrincipalGroup),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declared {
    #[serde(default)]
    groups: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    repositories: BTreeMap<String, DeclaredRights>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclaredRights {
    #[serde(default)]
    read: Vec<String>,
    #[serde(default)]
    write: Vec<String>,
    #[serde(default)]
    promote: Vec<String>,
    #[serde(default)]
    waive: Vec<String>,
    #[serde(default, rename = "set-policy")]
    set_policy: Vec<String>,
}

impl DeclaredRights {
    fn granted(self) -> Vec<(Action, Vec<String>)> {
        [
            (Action::Read, self.read),
            (Action::Write, self.write),
            (Action::Promote, self.promote),
            (Action::Waive, self.waive),
            (Action::SetPolicy, self.set_policy),
        ]
        .into_iter()
        .filter(|(_, names)| !names.is_empty())
        .collect()
    }
}

impl AccessDeclaration {
    /// The declaration `text` holds, as JSON: `{"groups": {"<name>": [...]}, "repositories":
    /// {"<name>": {"read": [...]}}}`.
    pub fn read(text: &str) -> Result<Self, InvalidAccess> {
        let declared: Declared = serde_json::from_str(text)?;
        let repositories = declared
            .repositories
            .into_iter()
            .map(|(name, rights)| (name, rights.granted()))
            .collect();
        Ok(Self {
            groups: PrincipalGroups::of(declared.groups)?,
            repositories,
        })
    }

    /// The groups it declares.
    pub fn groups(&self) -> &PrincipalGroups {
        &self.groups
    }

    /// The names of the repositories it gives rights on, in order.
    pub fn repositories(&self) -> impl Iterator<Item = &str> {
        self.repositories.keys().map(String::as_str)
    }

    /// The rights it gives on `repository`, none when it names it not.
    pub fn rights_on(&self, repository: &str) -> &[(Action, Vec<String>)] {
        self.repositories
            .get(repository)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_each_right_on_each_repository() {
        let access = AccessDeclaration::read(
            r#"{"repositories": {"web": {"read": ["ana"], "set-policy": ["ben"]}}}"#,
        )
        .unwrap();

        assert_eq!(
            access.rights_on("web"),
            [
                (Action::Read, vec!["ana".to_owned()]),
                (Action::SetPolicy, vec!["ben".to_owned()])
            ]
        );
    }

    #[test]
    fn refuses_a_right_it_does_not_offer_naming_it() {
        let refused =
            AccessDeclaration::read(r#"{"repositories": {"web": {"administer": ["ana"]}}}"#);

        assert!(refused.unwrap_err().to_string().contains("administer"));
    }

    #[test]
    fn refuses_a_key_it_does_not_know_naming_it() {
        let refused = AccessDeclaration::read(r#"{"repos": {}}"#);

        assert!(refused.unwrap_err().to_string().contains("repos"));
    }

    #[test]
    fn gives_no_right_on_a_repository_it_does_not_name() {
        assert_eq!(AccessDeclaration::default().rights_on("web"), []);
    }
}
