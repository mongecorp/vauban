use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::Rule;

/// A rule as a policy holds it: named, and signed by whoever last changed it (VFR-16).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoredRule {
    pub id: String,
    pub author: String,
    #[serde(with = "time::serde::rfc3339")]
    pub modified_at: OffsetDateTime,
    pub rule: Rule,
}

/// An ordered set of rules, reviewable as text.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    rules: Vec<AuthoredRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPolicy {
    #[error("the policy text is unreadable: {0}")]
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
        Ok(Self { rules })
    }

    pub fn rules(&self) -> &[AuthoredRule] {
        &self.rules
    }

    pub fn to_text(&self) -> String {
        let text = PolicyText {
            rules: self.rules.clone(),
        };
        toml::to_string(&text).expect("a policy always reads as TOML")
    }

    /// The text's rules, in its order; a rule the text changes is signed by `importer`.
    pub fn import(
        &self,
        text: &str,
        importer: &str,
        at: OffsetDateTime,
    ) -> Result<Self, InvalidPolicy> {
        let text: PolicyText =
            toml::from_str(text).map_err(|error| InvalidPolicy::Unreadable(error.to_string()))?;
        let rules = text
            .rules
            .into_iter()
            .map(|imported| self.authored(imported, importer, at))
            .collect();
        Self::new(rules)
    }

    fn authored(&self, imported: AuthoredRule, importer: &str, at: OffsetDateTime) -> AuthoredRule {
        match self.rules.iter().find(|rule| rule.id == imported.id) {
            Some(current) if current.rule == imported.rule => current.clone(),
            _ => AuthoredRule {
                author: importer.to_owned(),
                modified_at: at,
                ..imported
            },
        }
    }
}
