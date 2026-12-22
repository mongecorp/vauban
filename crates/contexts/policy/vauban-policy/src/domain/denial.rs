use time::OffsetDateTime;
use uuid::Uuid;

use vauban_provenance::contract::SignatureShortfall;

use super::Severity;

/// A refusal's permanent address, minted by Vauban and never borrowed from a decision.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DenialRef(String);

impl DenialRef {
    fn mint() -> Self {
        Self(format!("dn_{}", Uuid::now_v7().simple()))
    }

    pub fn from_kept(reference: String) -> Self {
        Self(reference)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why something may not pass: the rule that fired, who set it when, and the finding behind it
/// where there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub reference: DenialRef,
    pub rule: String,
    pub rule_author: String,
    pub rule_modified_at: OffsetDateTime,
    pub advisory: Option<String>,
    pub component: Option<String>,
    pub path: Option<String>,
    /// The authority of the repository the refusal was made in: who may read it. `None`
    /// for a denial kept before it was recorded.
    pub authority: Option<Uuid>,
    /// `None` for a denial kept before it was recorded.
    pub judged: Option<Judged>,
    pub severity: Option<Severity>,
    /// The version that fixes the finding behind it, as known when it was judged.
    pub fixed_version: Option<String>,
    /// Why no signature of the artefact was trusted, for a refusal requiring one.
    pub signature: Option<SignatureShortfall>,
}

/// What a refusal was judged on: an artefact, for a repository, against one advisory set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub repository: String,
    pub artefact: String,
    pub advisory_set: i64,
}

impl Denial {
    pub fn mint(rule: String, rule_author: String, rule_modified_at: OffsetDateTime) -> Self {
        Self {
            reference: DenialRef::mint(),
            rule,
            rule_author,
            rule_modified_at,
            advisory: None,
            component: None,
            path: None,
            authority: None,
            judged: None,
            severity: None,
            fixed_version: None,
            signature: None,
        }
    }

    /// Whether a waiver can clear it: only a refusal naming a finding, since only findings are
    /// waived.
    pub fn is_waivable(&self) -> bool {
        self.advisory.is_some() && self.component.is_some()
    }
}
