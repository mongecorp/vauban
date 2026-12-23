use serde::{Deserialize, Serialize};

/// The outbox topic of [`KeyChecksPage`].
pub const KEY_CHECKS_PAGE: &str = "key_checks.page";

/// The next page of checking signatures made with a key against each key a trust in force
/// declares, once a repository declared anew whom it trusts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyChecksPage {
    /// The last signature checked; none on the first page.
    pub after: Option<KeyCheckedUpTo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyCheckedUpTo {
    pub artefact: String,
    pub signature: String,
}
