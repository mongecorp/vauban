use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use vauban_identity_contract::{Action, PrincipalId, Resource};

use super::principal_name::is_a_name;

/// What a token is called by its owner: unique among the owner's tokens, revoked ones included,
/// so a name in the audit record always resolves to one token (amendment V-I).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TokenName(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a token name follows the rule of principal names")]
pub struct InvalidTokenName;

impl FromStr for TokenName {
    type Err = InvalidTokenName;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if !is_a_name(text) {
            return Err(InvalidTokenName);
        }
        Ok(Self(text.to_owned()))
    }
}

impl fmt::Display for TokenName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Whose a token is: a person's own, or a service account's, minted by an install administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Personal,
    Service,
}

/// How far a token reaches. It never grants more than its owner holds; it can only narrow that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenScope {
    /// Everything the owner may do.
    Everything,
    /// Only these actions on these repositories.
    Only(Vec<(Resource, Action)>),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidToken {
    #[error("a token expires, after a day at least and a year at most")]
    Lifetime,
    #[error("a token's scope names repositories, and at least one")]
    Scope,
}

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// The longest a token may live: it must expire, and a year is the ceiling.
pub const LONGEST_TOKEN_LIFETIME: Duration = Duration::from_secs(366 * 24 * 60 * 60);

/// A token as minted: its owner, name, kind and scope, and how long it lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenTerms {
    pub owner: PrincipalId,
    pub name: TokenName,
    pub kind: TokenKind,
    pub scope: TokenScope,
    pub lifetime: Duration,
}

impl TokenTerms {
    pub fn new(
        owner: PrincipalId,
        name: TokenName,
        kind: TokenKind,
        scope: TokenScope,
        lifetime: Duration,
    ) -> Result<Self, InvalidToken> {
        if !(DAY..=LONGEST_TOKEN_LIFETIME).contains(&lifetime) {
            return Err(InvalidToken::Lifetime);
        }
        if let TokenScope::Only(pairs) = &scope {
            let names_only_repositories = pairs
                .iter()
                .all(|(resource, _)| resource.repository_id().is_some());
            if pairs.is_empty() || !names_only_repositories {
                return Err(InvalidToken::Scope);
            }
        }
        Ok(Self {
            owner,
            name,
            kind,
            scope,
            lifetime,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> PrincipalId {
        PrincipalId::from_uuid(uuid::Uuid::now_v7())
    }

    fn name() -> TokenName {
        "jordan-laptop".parse().unwrap()
    }

    fn repository() -> Resource {
        Resource::repository(uuid::Uuid::now_v7())
    }

    fn terms(scope: TokenScope, lifetime: Duration) -> Result<TokenTerms, InvalidToken> {
        TokenTerms::new(owner(), name(), TokenKind::Personal, scope, lifetime)
    }

    #[test]
    fn a_token_lives_between_a_day_and_a_year() {
        assert!(terms(TokenScope::Everything, DAY).is_ok());
        assert!(terms(TokenScope::Everything, LONGEST_TOKEN_LIFETIME).is_ok());
    }

    #[test]
    fn a_token_must_expire_within_a_year() {
        let too_long = LONGEST_TOKEN_LIFETIME + DAY;
        assert_eq!(
            terms(TokenScope::Everything, too_long),
            Err(InvalidToken::Lifetime)
        );
    }

    #[test]
    fn a_token_lives_a_day_at_least() {
        let too_short = DAY - Duration::from_secs(1);
        assert_eq!(
            terms(TokenScope::Everything, too_short),
            Err(InvalidToken::Lifetime)
        );
    }

    #[test]
    fn a_scoped_token_names_at_least_one_repository() {
        assert_eq!(
            terms(TokenScope::Only(Vec::new()), DAY),
            Err(InvalidToken::Scope)
        );
        let scoped = TokenScope::Only(vec![(repository(), Action::Read)]);
        assert!(terms(scoped, DAY).is_ok());
    }

    #[test]
    fn a_scope_never_reaches_the_install() {
        let install = TokenScope::Only(vec![(Resource::install(), Action::Administer)]);
        assert_eq!(terms(install, DAY), Err(InvalidToken::Scope));
    }

    #[test]
    fn a_token_name_follows_the_rule_of_principal_names() {
        assert!("ci-releases".parse::<TokenName>().is_ok());
        assert!("Jordan Laptop".parse::<TokenName>().is_err());
    }
}
