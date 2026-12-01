//! The codes actions and token kinds are stored and sent as, read back into the vocabulary.

use vauban_identity_contract::Action;

use crate::application::IdentityStoreError;
use crate::domain::TokenKind;

const ACTIONS: [Action; 6] = [
    Action::Read,
    Action::Write,
    Action::Promote,
    Action::Administer,
    Action::Waive,
    Action::SetPolicy,
];

/// The action whose code this is; one stored by this context is always known.
pub fn action_from_code(code: &str) -> Result<Action, IdentityStoreError> {
    ACTIONS
        .into_iter()
        .find(|action| action.code() == code)
        .ok_or_else(|| IdentityStoreError(format!("an unknown action is stored: {code}")))
}

pub fn kind_code(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Personal => "personal",
        TokenKind::Service => "service",
    }
}

pub fn kind_from_code(code: &str) -> Result<TokenKind, IdentityStoreError> {
    match code {
        "personal" => Ok(TokenKind::Personal),
        "service" => Ok(TokenKind::Service),
        other => Err(IdentityStoreError(format!(
            "an unknown token kind is stored: {other}"
        ))),
    }
}
