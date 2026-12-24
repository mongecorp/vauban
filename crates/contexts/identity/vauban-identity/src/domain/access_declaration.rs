use std::collections::BTreeMap;

use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{Deserializer, Error as _, MapAccess, Visitor};
use vauban_identity_contract::Action;

use super::{InvalidPrincipalGroup, PrincipalGroups, PrincipalName};

/// Who may do what on each repository, by the repository's name and by principal name, as a
/// declaration of its own beside the repositories.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessDeclaration {
    service_accounts: Option<Vec<PrincipalName>>,
    groups: PrincipalGroups,
    install: Vec<(Action, Vec<String>)>,
    repositories: BTreeMap<String, Vec<(Action, Vec<String>)>>,
}

#[derive(Debug, thiserror::Error)]
pub enum InvalidAccess {
    #[error("the access declaration cannot be read: {0}")]
    Unreadable(#[from] serde_json::Error),
    #[error("the access declaration cannot be read: {0}")]
    Group(#[from] InvalidPrincipalGroup),
    #[error("the access declaration cannot be read: no service account can be named `{0}`")]
    ServiceAccount(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declared {
    #[serde(
        default,
        rename = "service-accounts",
        deserialize_with = "each_once_if_any"
    )]
    service_accounts: Option<BTreeMap<String, DeclaredAccount>>,
    #[serde(default, deserialize_with = "each_once")]
    groups: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    install: DeclaredInstallRights,
    #[serde(default, deserialize_with = "each_once")]
    repositories: BTreeMap<String, DeclaredRights>,
}

/// What is declared of a service account: nothing yet beyond its name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclaredAccount {}

fn each_once_if_any<'de, D, V>(deserializer: D) -> Result<Option<BTreeMap<String, V>>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    each_once(deserializer).map(Some)
}

/// A map in which a key given twice is refused by its name, where JSON would keep the last.
fn each_once<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct EachOnce<V>(PhantomData<V>);

    impl<'de, V: Deserialize<'de>> Visitor<'de> for EachOnce<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("an object naming each key once")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut kept = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, V>()? {
                if kept.contains_key(&key) {
                    return Err(A::Error::custom(format!("`{key}` is named twice")));
                }
                kept.insert(key, value);
            }
            Ok(kept)
        }
    }

    deserializer.deserialize_map(EachOnce(PhantomData))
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

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeclaredInstallRights {
    #[serde(default)]
    administer: Vec<String>,
    #[serde(default, rename = "set-policy")]
    set_policy: Vec<String>,
}

impl DeclaredInstallRights {
    fn granted(self) -> Vec<(Action, Vec<String>)> {
        [
            (Action::Administer, self.administer),
            (Action::SetPolicy, self.set_policy),
        ]
        .into_iter()
        .filter(|(_, names)| !names.is_empty())
        .collect()
    }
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

fn named(account: String) -> Result<PrincipalName, InvalidAccess> {
    account
        .parse()
        .map_err(|_| InvalidAccess::ServiceAccount(account))
}

impl AccessDeclaration {
    /// The declaration `text` holds, as JSON: `{"groups": {"<name>": [...]}, "install":
    /// {"administer": [...]}, "repositories": {"<name>": {"read": [...]}}}`.
    pub fn read(text: &str) -> Result<Self, InvalidAccess> {
        let declared: Declared = serde_json::from_str(text)?;
        let repositories = declared
            .repositories
            .into_iter()
            .map(|(name, rights)| (name, rights.granted()))
            .collect();
        let service_accounts = declared
            .service_accounts
            .map(|accounts| accounts.into_keys().map(named).collect())
            .transpose()?;
        Ok(Self {
            service_accounts,
            groups: PrincipalGroups::of(declared.groups)?,
            install: declared.install.granted(),
            repositories,
        })
    }

    /// The service accounts it lists; none when it says nothing of them, which leaves them as they are.
    pub fn service_accounts(&self) -> Option<&[PrincipalName]> {
        self.service_accounts.as_deref()
    }

    /// The groups it declares.
    pub fn groups(&self) -> &PrincipalGroups {
        &self.groups
    }

    /// The rights it gives on the install, none when it names none.
    pub fn install_rights(&self) -> &[(Action, Vec<String>)] {
        &self.install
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
    fn reads_the_service_accounts_it_lists() {
        let access =
            AccessDeclaration::read(r#"{"service-accounts": {"cluster": {}, "ci": {}}}"#).unwrap();

        assert_eq!(
            access.service_accounts(),
            Some(["ci".parse().unwrap(), "cluster".parse().unwrap()].as_slice())
        );
    }

    #[test]
    fn an_empty_list_of_service_accounts_is_not_a_missing_one() {
        let (empty, missing) = (r#"{"service-accounts": {}}"#, "{}");

        let listed = [empty, missing].map(|text| {
            let access = AccessDeclaration::read(text).unwrap();
            access.service_accounts().map(<[_]>::len)
        });

        assert_eq!(listed, [Some(0), None]);
    }

    #[test]
    fn refuses_a_service_account_no_principal_could_be_named_as() {
        let refused = AccessDeclaration::read(r#"{"service-accounts": {"CI Build": {}}}"#);

        assert!(refused.unwrap_err().to_string().contains("`CI Build`"));
    }

    #[test]
    fn refuses_a_service_account_listed_twice_naming_it() {
        let refused = AccessDeclaration::read(r#"{"service-accounts": {"ci": {}, "ci": {}}}"#);

        assert!(refused.unwrap_err().to_string().contains("`ci`"));
    }

    #[test]
    fn refuses_a_setting_no_service_account_has_naming_it() {
        let refused = AccessDeclaration::read(r#"{"service-accounts": {"ci": {"admin": true}}}"#);

        assert!(refused.unwrap_err().to_string().contains("admin"));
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
    fn refuses_a_repository_named_twice_naming_it() {
        let refused = AccessDeclaration::read(
            r#"{"repositories": {"web": {"read": ["ana"]}, "web": {"read": ["ben"]}}}"#,
        );

        assert!(refused.unwrap_err().to_string().contains("`web`"));
    }

    #[test]
    fn refuses_a_group_declared_twice_naming_it() {
        let refused =
            AccessDeclaration::read(r#"{"groups": {"backend": ["ana"], "backend": ["ben"]}}"#);

        assert!(refused.unwrap_err().to_string().contains("`backend`"));
    }

    #[test]
    fn refuses_a_right_given_twice_on_one_repository_naming_it() {
        let refused = AccessDeclaration::read(
            r#"{"repositories": {"web": {"read": ["ana"], "read": ["ben"]}}}"#,
        );

        assert!(refused.unwrap_err().to_string().contains("read"));
    }

    #[test]
    fn reads_who_administers_the_install_and_who_sets_its_policy() {
        let access = AccessDeclaration::read(
            r#"{"install": {"administer": ["ana"], "set-policy": ["ben", "@security"]}}"#,
        )
        .unwrap();

        assert_eq!(
            access.install_rights(),
            [
                (Action::Administer, vec!["ana".to_owned()]),
                (
                    Action::SetPolicy,
                    vec!["ben".to_owned(), "@security".to_owned()]
                )
            ]
        );
    }

    #[test]
    fn refuses_an_install_right_it_does_not_offer_naming_it() {
        let refused = AccessDeclaration::read(r#"{"install": {"read": ["ana"]}}"#);

        assert!(refused.unwrap_err().to_string().contains("read"));
    }

    #[test]
    fn refuses_an_install_right_given_twice_naming_it() {
        let refused = AccessDeclaration::read(
            r#"{"install": {"administer": ["ana"], "administer": ["ben"]}}"#,
        );

        assert!(refused.unwrap_err().to_string().contains("administer"));
    }

    #[test]
    fn gives_no_install_right_when_it_names_none() {
        assert_eq!(AccessDeclaration::default().install_rights(), []);
    }

    #[test]
    fn gives_no_right_on_a_repository_it_does_not_name() {
        assert_eq!(AccessDeclaration::default().rights_on("web"), []);
    }
}
