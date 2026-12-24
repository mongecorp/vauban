use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::Rule;

/// A rule as a policy holds it: named, and signed by whoever last changed it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoredRule {
    pub id: String,
    pub author: String,
    #[serde(with = "time::serde::rfc3339")]
    pub modified_at: OffsetDateTime,
    /// Repositories that do not inherit the rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_for: Vec<String>,
    pub rule: Rule,
}

/// An ordered set of rules, reviewable as text.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    rules: Vec<AuthoredRule>,
    /// The declared repositories, by id, as far as they were given.
    declared: HashMap<Uuid, String>,
}

/// Unknown composition is refused until an operator decides otherwise.
impl Default for Policy {
    fn default() -> Self {
        Self {
            rules: vec![AuthoredRule {
                id: "known-composition".to_owned(),
                author: "vauban".to_owned(),
                modified_at: DEFAULT_POLICY_WRITTEN_AT,
                disabled_for: vec![],
                rule: Rule::CompositionQuality {
                    refuses_partial: false,
                },
            }],
            declared: HashMap::new(),
        }
    }
}

const DEFAULT_POLICY_WRITTEN_AT: OffsetDateTime = time::macros::datetime!(2026-12-05 00:00 UTC);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPolicy {
    /// Where the text cannot be read, and why.
    #[error("{0}")]
    Unreadable(String),
    #[error("two rules are named `{0}`")]
    DuplicateRule(String),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyText {
    rules: Vec<AuthoredRule>,
}

impl Policy {
    pub fn new(rules: Vec<AuthoredRule>) -> Result<Self, InvalidPolicy> {
        let mut ids = HashSet::new();
        if let Some(duplicate) = rules.iter().find(|rule| !ids.insert(rule.id.as_str())) {
            return Err(InvalidPolicy::DuplicateRule(duplicate.id.clone()));
        }
        Ok(Self::of(rules))
    }

    fn of(rules: Vec<AuthoredRule>) -> Self {
        Self {
            rules,
            declared: HashMap::new(),
        }
    }

    pub fn rules(&self) -> &[AuthoredRule] {
        &self.rules
    }

    /// The same rules, each author `names` knows given by that name instead.
    pub fn with_authors_named(&self, names: &HashMap<String, String>) -> Self {
        let rules = self
            .rules
            .iter()
            .map(|rule| AuthoredRule {
                author: names
                    .get(&rule.author)
                    .cloned()
                    .unwrap_or_else(|| rule.author.clone()),
                ..rule.clone()
            })
            .collect();
        Self::of(rules)
    }

    /// Whether any rule judges the licences of an artefact's components.
    pub fn judges_licences(&self) -> bool {
        self.rules
            .iter()
            .any(|authored| authored.rule.judges_licences())
    }

    /// Whether any rule judges what is attached to an artefact.
    pub fn judges_attachments(&self) -> bool {
        self.rules
            .iter()
            .any(|authored| authored.rule.judges_attachments())
    }

    /// Whether some rule is disabled for a repository.
    pub fn exempts_repositories(&self) -> bool {
        self.rules.iter().any(|rule| !rule.disabled_for.is_empty())
    }

    /// The same policy, knowing the declared repositories its rules may be disabled for.
    pub fn knowing(self, declared: impl IntoIterator<Item = (Uuid, String)>) -> Self {
        Self {
            declared: declared.into_iter().collect(),
            ..self
        }
    }

    /// The rules a declared repository inherits.
    pub fn for_repository(&self, repository: &str) -> Self {
        self.except_disabled_for(&[repository])
    }

    /// The rules inherited by `repository`, reached under the declared one `authority`: neither those
    /// disabled for it nor those disabled for the declared one.
    pub fn for_reached(&self, repository: &str, authority: Uuid) -> Self {
        let declared = self.declared.get(&authority).map(String::as_str);
        self.except_disabled_for(&[repository, declared.unwrap_or(repository)])
    }

    fn except_disabled_for(&self, repositories: &[&str]) -> Self {
        let rules = self
            .rules
            .iter()
            .filter(|rule| {
                !rule
                    .disabled_for
                    .iter()
                    .any(|disabled| repositories.contains(&disabled.as_str()))
            })
            .cloned()
            .collect();
        Self::of(rules)
    }

    pub fn to_text(&self) -> String {
        let text = PolicyText {
            rules: self.rules.clone(),
        };
        toml::to_string(&text).expect("a policy always reads as TOML")
    }

    /// A policy this install kept, authors included.
    pub fn from_kept_text(text: &str) -> Result<Self, InvalidPolicy> {
        Self::new(rules_of(text)?)
    }

    /// The text's rules, in its order; a rule the text changes is signed by `importer`.
    pub fn import(
        &self,
        text: &str,
        importer: &str,
        at: OffsetDateTime,
    ) -> Result<Self, InvalidPolicy> {
        let rules = rules_of(text)?
            .into_iter()
            .map(|imported| self.authored(imported, importer, at))
            .collect();
        Self::new(rules)
    }

    fn authored(&self, imported: AuthoredRule, importer: &str, at: OffsetDateTime) -> AuthoredRule {
        match self.rules.iter().find(|rule| rule.id == imported.id) {
            Some(current)
                if current.rule == imported.rule
                    && current.disabled_for == imported.disabled_for =>
            {
                current.clone()
            }
            _ => AuthoredRule {
                author: importer.to_owned(),
                modified_at: at,
                ..imported
            },
        }
    }
}

fn rules_of(text: &str) -> Result<Vec<AuthoredRule>, InvalidPolicy> {
    let read: PolicyText = toml::from_str(text).map_err(|error| unreadable(text, &error))?;
    Ok(read.rules)
}

fn unreadable(text: &str, error: &toml::de::Error) -> InvalidPolicy {
    let Some(span) = error.span() else {
        return InvalidPolicy::Unreadable(error.message().to_owned());
    };
    let before = &text[..span.start];
    let line = before.matches('\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
    let column = before[line_start..].chars().count() + 1;
    InvalidPolicy::Unreadable(format!("line {line}, column {column}: {}", error.message()))
}
