use time::OffsetDateTime;
use uuid::Uuid;

/// A refusal's permanent address, minted by Vauban and never borrowed from a decision (V-M).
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

/// Why something may not pass: the rule that fired, and who set it when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub reference: DenialRef,
    pub rule: String,
    pub rule_author: String,
    pub rule_modified_at: OffsetDateTime,
}

impl Denial {
    pub fn mint(rule: String, rule_author: String, rule_modified_at: OffsetDateTime) -> Self {
        Self {
            reference: DenialRef::mint(),
            rule,
            rule_author,
            rule_modified_at,
        }
    }
}
