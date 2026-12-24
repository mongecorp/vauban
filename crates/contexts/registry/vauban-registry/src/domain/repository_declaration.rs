use std::str::FromStr;

use vauban_ecosystem::contract::{Ecosystem, UnknownEcosystem};
use vauban_identity_contract::Action;

use super::{
    InvalidRepositoryName, InvalidUpstream, RepositoryName, RepositoryRules, UnknownRule, Upstream,
    upstream,
};

/// A repository as configuration declares it: `name` for a local one, `name=upstream` for a
/// remote, `name=[member+member]` for a virtual one, each followed by `;rule`s and by grants,
/// `;action=principal+principal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryDeclaration {
    pub name: RepositoryName,
    pub kind: DeclaredKind,
    /// The ecosystem it serves, `;ecosystem=npm`; OCI when the declaration names none.
    pub ecosystem: Ecosystem,
    pub rules: RepositoryRules,
    /// Whether anyone may read it without a credential; a grant, not a rule the registry keeps.
    pub is_anonymous_readable: bool,
    /// Who may do what, by principal name: grants the identity context keeps, not rules.
    pub grants: Vec<(Action, Vec<String>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclaredKind {
    Local,
    Remote(Upstream),
    Virtual(Vec<RepositoryName>),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidDeclaration {
    #[error(transparent)]
    Name(#[from] InvalidRepositoryName),
    #[error(transparent)]
    Upstream(#[from] InvalidUpstream),
    #[error(
        "entry {position} of the declaration: an upstream is a registry host, then an optional \
         path; credentials go only in the file VAUBAN_UPSTREAM_CREDENTIALS names, or \
         VAUBAN_NPM_UPSTREAM_CREDENTIALS for an npm repository"
    )]
    UpstreamAddress { position: usize },
    #[error("a virtual repository groups at least one member")]
    EmptyGroup,
    #[error(transparent)]
    Rule(#[from] UnknownRule),
    #[error(transparent)]
    Ecosystem(#[from] UnknownEcosystem),
}

const ANONYMOUS_READ: &str = "anonymous-read";
const ECOSYSTEM: &str = "ecosystem=";

/// Every repository a declaration's entries declare; a blank entry declares none.
pub fn declarations(
    entries: &[impl AsRef<str>],
) -> Result<Vec<RepositoryDeclaration>, InvalidDeclaration> {
    if let Some(index) = entries
        .iter()
        .position(|entry| !is_upstream_an_address(entry.as_ref().trim()))
    {
        return Err(InvalidDeclaration::UpstreamAddress {
            position: index + 1,
        });
    }
    entries
        .iter()
        .map(|entry| entry.as_ref().trim())
        .filter(|entry| !entry.is_empty())
        .map(str::parse)
        .collect()
}

/// Whether the upstream `entry` names, if it names one, is a host and a path alone. An `@` that
/// neither a grant nor an npm scope explains is a piece of credentials.
fn is_upstream_an_address(entry: &str) -> bool {
    let (repository, rules) = entry.split_once(';').unwrap_or((entry, ""));
    let (name, declared) = match repository.split_once('=') {
        Some((name, declared)) => (name, Some(declared)),
        None => (repository, None),
    };
    let is_address = declared.is_none_or(|declared| {
        declared.starts_with('[')
            || (!upstream::states_credentials(declared) && declared.parse::<Upstream>().is_ok())
    });
    is_address
        && !name.contains('@')
        && rules
            .split(';')
            .all(|rule| !rule.contains('@') || is_grant(rule))
}

fn is_grant(rule: &str) -> bool {
    rule.split_once('=')
        .is_some_and(|(key, _)| GRANTABLE.iter().any(|(spelled, _)| *spelled == key))
}

impl FromStr for RepositoryDeclaration {
    type Err = InvalidDeclaration;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (repository, rules) = text.split_once(';').unwrap_or((text, ""));
        let (name, kind) = match repository.split_once('=') {
            Some((name, declared)) => (name, declared.parse()?),
            None => (repository, DeclaredKind::Local),
        };
        let mut is_anonymous_readable = false;
        let mut ecosystem = Ecosystem::Oci;
        let mut grants = Vec::new();
        let mut kept = Vec::new();
        for rule in rules.split(';') {
            if rule == ANONYMOUS_READ {
                is_anonymous_readable = true;
            } else if let Some(named) = rule.strip_prefix(ECOSYSTEM) {
                ecosystem = named.parse()?;
            } else if let Some(grant) = grant(rule)? {
                grants.push(grant);
            } else {
                kept.push(rule);
            }
        }
        Ok(Self {
            name: name.parse()?,
            kind,
            ecosystem,
            rules: kept.join(";").parse()?,
            is_anonymous_readable,
            grants,
        })
    }
}

/// The actions a declaration may grant, as it spells them.
const GRANTABLE: [(&str, Action); 6] = [
    ("read", Action::Read),
    ("write", Action::Write),
    ("promote", Action::Promote),
    ("waive", Action::Waive),
    ("set-policy", Action::SetPolicy),
    ("administer", Action::Administer),
];

/// `action=name+name` as a grant; any other rule is none.
fn grant(rule: &str) -> Result<Option<(Action, Vec<String>)>, InvalidDeclaration> {
    let Some((key, names)) = rule.split_once('=') else {
        return Ok(None);
    };
    let Some((_, action)) = GRANTABLE.iter().find(|(spelled, _)| *spelled == key) else {
        return Ok(None);
    };
    let names: Vec<String> = names.split('+').map(str::to_owned).collect();
    if names.iter().any(String::is_empty) {
        return Err(InvalidDeclaration::Rule(UnknownRule(rule.to_owned())));
    }
    Ok(Some((*action, names)))
}

impl FromStr for DeclaredKind {
    type Err = InvalidDeclaration;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let Some(group) = text
            .strip_prefix('[')
            .and_then(|text| text.strip_suffix(']'))
        else {
            return Ok(Self::Remote(text.parse()?));
        };
        if group.is_empty() {
            return Err(InvalidDeclaration::EmptyGroup);
        }
        let members = group.split('+').map(str::parse).collect::<Result<_, _>>()?;
        Ok(Self::Virtual(members))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declared(text: &str) -> RepositoryDeclaration {
        text.parse().unwrap()
    }

    fn names(entries: &[&str]) -> Vec<String> {
        declarations(entries)
            .unwrap()
            .iter()
            .map(|declared| declared.name.to_string())
            .collect()
    }

    #[test]
    fn an_empty_declaration_declares_nothing() {
        assert_eq!(names(&[""]), Vec::<String>::new());
    }

    #[test]
    fn a_blank_entry_among_others_declares_nothing() {
        assert_eq!(
            names(&["team/app", " ", "releases", ""]),
            ["team/app", "releases"]
        );
    }

    #[test]
    fn a_repository_declared_without_an_ecosystem_is_an_oci_one() {
        assert_eq!(declared("team/app").ecosystem, Ecosystem::Oci);
    }

    #[test]
    fn an_ecosystem_rule_declares_the_repository_s_ecosystem() {
        assert_eq!(declared("team/js;ecosystem=npm").ecosystem, Ecosystem::Npm);
    }

    #[test]
    fn declares_a_maven_repository() {
        assert_eq!(
            declared("team/java;ecosystem=maven").ecosystem,
            Ecosystem::Maven
        );
    }

    #[test]
    fn an_ecosystem_no_protocol_answers_to_is_refused() {
        assert_eq!(
            "team/py;ecosystem=pypi".parse::<RepositoryDeclaration>(),
            Err(InvalidDeclaration::Ecosystem(UnknownEcosystem(
                "pypi".to_owned()
            )))
        );
    }

    #[test]
    fn a_name_alone_declares_a_local_repository() {
        let declared = declared("team/app");
        assert_eq!(declared.name.to_string(), "team/app");
        assert_eq!(declared.kind, DeclaredKind::Local);
    }

    #[test]
    fn a_name_and_an_upstream_declare_a_remote_repository() {
        let declared = declared("dockerhub=registry-1.docker.io");
        assert_eq!(declared.name.to_string(), "dockerhub");
        assert_eq!(
            declared.kind,
            DeclaredKind::Remote("https://registry-1.docker.io".parse().unwrap())
        );
    }

    #[test]
    fn a_name_and_a_bracketed_group_declare_a_virtual_repository_over_its_members_in_order() {
        let declared = declared("docker=[dockerhub+team]");
        assert_eq!(declared.name.to_string(), "docker");
        assert_eq!(
            declared.kind,
            DeclaredKind::Virtual(vec!["dockerhub".parse().unwrap(), "team".parse().unwrap()])
        );
    }

    #[test]
    fn rules_follow_the_repository_after_a_semicolon() {
        assert!(declared("releases;immutable").rules.is_immutable);
        let remote = declared("dockerhub=registry-1.docker.io;immutable");
        assert!(remote.rules.is_immutable);
        assert_eq!(
            remote.kind,
            DeclaredKind::Remote("https://registry-1.docker.io".parse().unwrap())
        );
        assert!(!declared("team/app").rules.is_immutable);
    }

    #[test]
    fn anonymous_read_is_declared_among_the_rules_and_off_unless_it_is() {
        let public = declared("public/app;anonymous-read;immutable");
        assert!(public.is_anonymous_readable);
        assert!(public.rules.is_immutable);
        assert!(!declared("team/app;immutable").is_anonymous_readable);
    }

    #[test]
    fn names_who_may_do_what_on_the_repository() {
        let declared = declared("team/app;read=jordan+ci;write=ci;promote=lead;keep-last=5");
        assert_eq!(
            declared.grants,
            [
                (Action::Read, vec!["jordan".to_owned(), "ci".to_owned()]),
                (Action::Write, vec!["ci".to_owned()]),
                (Action::Promote, vec!["lead".to_owned()]),
            ]
        );
        assert_eq!(declared.rules.keep_last, Some(5));
    }

    #[test]
    fn every_action_can_be_declared() {
        let declared =
            declared("team/app;read=a;write=a;promote=a;waive=a;set-policy=a;administer=a");
        assert_eq!(declared.grants.len(), 6);
    }

    #[test]
    fn a_repository_declares_no_grant_unless_it_names_one() {
        assert!(declared("team/app;immutable").grants.is_empty());
    }

    #[test]
    fn refuses_a_grant_naming_nobody() {
        assert!("team/app;write=".parse::<RepositoryDeclaration>().is_err());
        assert!(
            "team/app;write=ci+"
                .parse::<RepositoryDeclaration>()
                .is_err()
        );
    }

    #[test]
    fn refuses_a_rule_it_does_not_know() {
        assert_eq!(
            "releases;frozen".parse::<RepositoryDeclaration>(),
            Err(InvalidDeclaration::Rule(UnknownRule("frozen".to_owned())))
        );
    }

    #[test]
    fn refuses_an_invalid_name_or_upstream() {
        assert!(
            "Bad=registry-1.docker.io"
                .parse::<RepositoryDeclaration>()
                .is_err()
        );
        assert!("dockerhub=".parse::<RepositoryDeclaration>().is_err());
    }

    #[test]
    fn refuses_an_upstream_stating_credentials_whatever_its_ecosystem_naming_its_position() {
        assert_eq!(
            [
                "https://robot:hunter2@registry.example/library",
                "robot@registry.example",
                "https://robot:hunter2@registry.example/npm;ecosystem=npm",
                "https://robot:hunter2@registry.example/maven2;ecosystem=maven",
                "ftp://robot:hunter2@registry.example",
                "https://robot:hun/ter2@registry.example",
                "https://robot:hunter2/@registry.example",
            ]
            .map(|upstream| declarations(&["team/app".to_owned(), format!("remote={upstream}")])),
            [const { Err(InvalidDeclaration::UpstreamAddress { position: 2 }) }; 7]
        );
    }

    #[test]
    fn refuses_credentials_holding_what_separates_entries_or_rules_before_reading_any_piece() {
        assert_eq!(
            [
                declarations(&["remote=https://robot:hunter2;immutable;4@registry.example"]),
                declarations(&[
                    "remote=https://robot:hunter2",
                    "UNREADABLE",
                    "4@registry.example"
                ]),
                declarations(&["remote=https://robot:hunter2", "a=b4@registry.example"]),
                declarations(&["remote=https://robot:hunter2;read=4@registry.example"]),
            ],
            [1, 1, 1, 1].map(|position| Err(InvalidDeclaration::UpstreamAddress { position }))
        );
    }

    #[test]
    fn names_the_position_of_an_upstream_that_is_no_address() {
        assert_eq!(
            ["", "/library/nginx", "ftp://registry.example"]
                .map(|upstream| declarations(&[format!("remote={upstream}")])),
            [const { Err(InvalidDeclaration::UpstreamAddress { position: 1 }) }; 3]
        );
    }

    #[test]
    fn a_remote_may_be_at_an_ipv6_address() {
        assert_eq!(
            declarations(&["remote=http://[::1]:5000/library"]).unwrap()[0].kind,
            DeclaredKind::Remote("http://[::1]:5000/library".parse().unwrap())
        );
    }

    #[test]
    fn a_remote_may_cover_one_npm_scope_of_its_upstream() {
        assert_eq!(
            declarations(&["acme=https://registry.example:8443/npm/@acme;ecosystem=npm"]).unwrap()
                [0]
            .kind,
            DeclaredKind::Remote("https://registry.example:8443/npm/@acme".parse().unwrap())
        );
    }

    #[test]
    fn a_remote_covering_an_npm_scope_keeps_the_group_its_grant_names() {
        assert_eq!(
            declarations(&["acme=https://registry.example/npm/@acme;ecosystem=npm;read=@backend"])
                .unwrap()[0]
                .grants,
            [(Action::Read, vec!["@backend".to_owned()])]
        );
    }

    #[test]
    fn a_grant_may_name_a_principal_holding_an_at_sign() {
        assert_eq!(
            declarations(&["team/app;read=jordan@corp.example"]).unwrap()[0].grants,
            [(Action::Read, vec!["jordan@corp.example".to_owned()])]
        );
    }

    #[test]
    fn refuses_a_group_without_members_or_with_an_invalid_one() {
        assert_eq!(
            "docker=[]".parse::<RepositoryDeclaration>(),
            Err(InvalidDeclaration::EmptyGroup)
        );
        assert!("docker=[team+]".parse::<RepositoryDeclaration>().is_err());
    }
}
