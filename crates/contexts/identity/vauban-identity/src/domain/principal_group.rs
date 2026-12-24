use std::collections::BTreeMap;

use super::principal_name::is_a_name;

/// What marks a group where a name is expected: `@backend`.
pub const GROUP_MARK: char = '@';

/// The groups a declaration names once, each a name and the names of its members.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrincipalGroups(BTreeMap<String, Vec<String>>);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPrincipalGroup {
    #[error("`{0}` is no group name: a group is named as a principal is")]
    Name(String),
    #[error("the group `{0}` names no member")]
    NoMember(String),
    #[error("the group `{group}` names `{member}`: a group holds names, not groups")]
    Nested { group: String, member: String },
    #[error("the group `{group}` names `{member}`, which no principal could be named")]
    Member { group: String, member: String },
}

impl PrincipalGroups {
    /// The groups `declared` names, each with its members.
    pub fn of(declared: BTreeMap<String, Vec<String>>) -> Result<Self, InvalidPrincipalGroup> {
        for (group, members) in &declared {
            if !is_a_name(group) {
                return Err(InvalidPrincipalGroup::Name(group.clone()));
            }
            if members.is_empty() {
                return Err(InvalidPrincipalGroup::NoMember(group.clone()));
            }
            if let Some(member) = members.iter().find(|member| member.starts_with(GROUP_MARK)) {
                return Err(InvalidPrincipalGroup::Nested {
                    group: group.clone(),
                    member: member.clone(),
                });
            }
            if let Some(member) = members.iter().find(|member| !is_a_name(member)) {
                return Err(InvalidPrincipalGroup::Member {
                    group: group.clone(),
                    member: member.clone(),
                });
            }
        }
        Ok(Self(declared))
    }

    /// Each group `names` marks that is not declared, once, in order.
    pub fn undeclared<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        let mut undeclared: Vec<String> = names
            .into_iter()
            .filter_map(|name| name.strip_prefix(GROUP_MARK))
            .filter(|group| !self.0.contains_key(*group))
            .map(|group| format!("{GROUP_MARK}{group}"))
            .collect();
        undeclared.sort_unstable();
        undeclared.dedup();
        undeclared
    }

    /// The names `name` stands for: the members of the group it marks, else itself; a group not
    /// declared stands for nobody.
    pub fn expanded<'a>(&'a self, name: &'a str) -> Vec<&'a str> {
        match name.strip_prefix(GROUP_MARK) {
            Some(group) => self
                .0
                .get(group)
                .map(|members| members.iter().map(String::as_str).collect())
                .unwrap_or_default(),
            None => vec![name],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn groups(declared: &[(&str, &[&str])]) -> Result<PrincipalGroups, InvalidPrincipalGroup> {
        PrincipalGroups::of(
            declared
                .iter()
                .map(|(group, members)| {
                    let members = members.iter().map(|member| (*member).to_owned()).collect();
                    ((*group).to_owned(), members)
                })
                .collect(),
        )
    }

    #[test]
    fn a_marked_name_stands_for_the_members_of_its_group() {
        let groups = groups(&[("backend", &["ana", "ben"])]).unwrap();

        assert_eq!(groups.expanded("@backend"), ["ana", "ben"]);
    }

    #[test]
    fn a_name_without_the_mark_stands_for_itself() {
        let groups = groups(&[("backend", &["ana"])]).unwrap();

        assert_eq!(groups.expanded("backend"), ["backend"]);
    }

    #[test]
    fn says_each_marked_group_not_declared_once() {
        let groups = groups(&[("backend", &["ana"])]).unwrap();

        let undeclared = groups.undeclared(["@ops", "@backend", "ops", "@ops", "@web"]);

        assert_eq!(undeclared, ["@ops", "@web"]);
    }

    #[test]
    fn refuses_a_group_name_no_principal_could_hold() {
        assert_eq!(
            groups(&[("Back End", &["ana"])]),
            Err(InvalidPrincipalGroup::Name("Back End".to_owned()))
        );
    }

    #[test]
    fn refuses_a_group_that_names_no_member() {
        assert_eq!(
            groups(&[("backend", &[])]),
            Err(InvalidPrincipalGroup::NoMember("backend".to_owned()))
        );
    }

    #[test]
    fn refuses_a_member_name_no_principal_could_hold() {
        assert_eq!(
            groups(&[("backend", &["ana", "Ben"])]),
            Err(InvalidPrincipalGroup::Member {
                group: "backend".to_owned(),
                member: "Ben".to_owned()
            })
        );
    }

    #[test]
    fn refuses_a_group_that_names_a_group() {
        assert_eq!(
            groups(&[("backend", &["ana", "@ops"]), ("ops", &["ben"])]),
            Err(InvalidPrincipalGroup::Nested {
                group: "backend".to_owned(),
                member: "@ops".to_owned()
            })
        );
    }
}
