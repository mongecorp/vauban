use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::macros::datetime;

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
}

/// What Vauban does not know the components of is refused until an operator decides otherwise.
impl Default for Policy {
    fn default() -> Self {
        let by_vauban = |id: &str, modified_at, rule| AuthoredRule {
            id: id.to_owned(),
            author: "vauban".to_owned(),
            modified_at,
            disabled_for: vec![],
            rule,
        };
        Self {
            rules: vec![
                by_vauban(
                    "known-composition",
                    datetime!(2026-12-05 00:00 UTC),
                    Rule::CompositionQuality {
                        refuses_partial: false,
                        accepts_signed_supply: false,
                    },
                ),
                by_vauban(
                    "known-components",
                    datetime!(2026-12-24 00:00 UTC),
                    Rule::ComponentsKnown,
                ),
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPolicy {
    /// Where the text cannot be read, and why.
    #[error("{0}")]
    Unreadable(String),
    #[error("two rules are named `{0}`")]
    DuplicateRule(String),
}

#[derive(Serialize)]
struct PolicyText {
    rules: Vec<AuthoredRule>,
}

/// A policy's text as read: who wrote each rule, and when, if it says.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenPolicy {
    rules: Vec<WrittenRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenRule {
    id: String,
    author: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    modified_at: Option<OffsetDateTime>,
    #[serde(default)]
    disabled_for: Vec<String>,
    rule: Rule,
}

impl Policy {
    pub fn new(rules: Vec<AuthoredRule>) -> Result<Self, InvalidPolicy> {
        let mut ids = HashSet::new();
        if let Some(duplicate) = rules.iter().find(|rule| !ids.insert(rule.id.as_str())) {
            return Err(InvalidPolicy::DuplicateRule(duplicate.id.clone()));
        }
        Ok(Self { rules })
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
        Self { rules }
    }

    /// Whether any rule judges the licences of an artefact's components.
    pub fn judges_licences(&self) -> bool {
        self.rules
            .iter()
            .any(|authored| authored.rule.judges_licences())
    }

    /// Whether a composition rule lets a signed SBOM stand in for a composition Vauban could not
    /// read.
    pub fn accepts_signed_supply(&self) -> bool {
        self.rules.iter().any(|authored| {
            matches!(
                authored.rule,
                Rule::CompositionQuality {
                    accepts_signed_supply: true,
                    ..
                }
            )
        })
    }

    /// Whether a rule refuses an artefact of a type nothing composes unless its components are
    /// known.
    pub fn requires_known_components(&self) -> bool {
        self.rules
            .iter()
            .any(|authored| authored.rule == Rule::ComponentsKnown)
    }

    /// Whether any rule judges what is attached to an artefact.
    pub fn judges_attachments(&self) -> bool {
        self.rules
            .iter()
            .any(|authored| authored.rule.judges_attachments())
    }

    /// Whether any rule judges an SBOM supplied for an artefact.
    pub fn judges_supply(&self) -> bool {
        self.rules
            .iter()
            .any(|authored| authored.rule.judges_supply())
    }

    /// Whether some rule is disabled for a repository.
    pub fn exempts_repositories(&self) -> bool {
        self.rules.iter().any(|rule| !rule.disabled_for.is_empty())
    }

    /// The rules disabled for none of `repositories`.
    pub(super) fn except_disabled_for(&self, repositories: &[&str]) -> Self {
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
        Self { rules }
    }

    pub fn to_text(&self) -> String {
        let text = PolicyText {
            rules: self.rules.clone(),
        };
        toml::to_string(&text).expect("a policy always reads as TOML")
    }

    /// A policy this install kept, authors included.
    pub fn from_kept_text(text: &str) -> Result<Self, InvalidPolicy> {
        let rules = rules_of(text)?
            .into_iter()
            .map(kept)
            .collect::<Result<_, _>>()?;
        Self::new(rules)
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
            .map(|written| self.authored(written, importer, at))
            .collect();
        Self::new(rules)
    }

    fn authored(&self, written: WrittenRule, importer: &str, at: OffsetDateTime) -> AuthoredRule {
        match self.rules.iter().find(|rule| rule.id == written.id) {
            Some(current)
                if current.rule == written.rule && current.disabled_for == written.disabled_for =>
            {
                current.clone()
            }
            _ => AuthoredRule {
                id: written.id,
                author: importer.to_owned(),
                modified_at: at,
                disabled_for: written.disabled_for,
                rule: written.rule,
            },
        }
    }
}

fn rules_of(text: &str) -> Result<Vec<WrittenRule>, InvalidPolicy> {
    let read: WrittenPolicy = toml::from_str(text).map_err(|error| unreadable(text, &error))?;
    Ok(read.rules)
}

/// A rule this install kept, which always names who last changed it and when.
fn kept(written: WrittenRule) -> Result<AuthoredRule, InvalidPolicy> {
    let (Some(author), Some(modified_at)) = (written.author, written.modified_at) else {
        return Err(InvalidPolicy::Unreadable(format!(
            "the kept rule `{}` names no author or date",
            written.id
        )));
    };
    Ok(AuthoredRule {
        id: written.id,
        author,
        modified_at,
        disabled_for: written.disabled_for,
        rule: written.rule,
    })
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

/// Whether `draft` holds a TOML comment, which a policy put in force does not keep.
pub fn holds_comments(draft: &str) -> bool {
    toml_parser::Source::new(draft)
        .lex()
        .any(|token| token.kind() == toml_parser::lexer::TokenKind::Comment)
}
