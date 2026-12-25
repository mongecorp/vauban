//! The tokens a declaration has service accounts take from a Secret, once the rest of it is applied:
//! whatever a Secret holds, it holds back nothing but the token of its account.

use std::time::SystemTime;

use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Decision, PrincipalId,
    Resource,
};

use super::IdentityStoreError;
use crate::domain::{
    DeclaredToken, NoTokenInSecret, PrincipalName, SecretName, TokenHash, token_in_pull_secret,
};

/// Where the pull Secrets a declaration names are read.
pub trait PullSecrets: Send + Sync {
    /// What `secret` holds; none where it is missing or empty.
    fn read(
        &self,
        secret: &SecretName,
    ) -> impl Future<Output = Result<Option<String>, PullSecretsUnavailable>> + Send;
}

/// Why a Secret could not be read, never repeating what it holds.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct PullSecretsUnavailable(pub String);

/// The tokens declared accounts hold from a Secret, found by the hash of their secret.
pub trait DeclaredTokens: Send + Sync {
    /// Has `token` be the declared one of `account`, received now unless it is known already; the
    /// one it replaces is accepted for a while yet.
    fn take(
        &self,
        account: &PrincipalName,
        token: &TokenHash,
    ) -> impl Future<Output = Result<Taking, IdentityStoreError>> + Send;

    /// Lets go of the declared token of each of `accounts`, accepted for a while yet.
    fn let_go(
        &self,
        accounts: &[PrincipalName],
    ) -> impl Future<Output = Result<Vec<FormerToken>, IdentityStoreError>> + Send;
}

/// What having an account take a token came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taking {
    Taken(TakenToken),
    Revoked {
        token: uuid::Uuid,
        owner: PrincipalId,
    },
    Ended,
    HeldByAnother,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenToken {
    pub token: uuid::Uuid,
    pub owner: PrincipalId,
    pub ends_at: SystemTime,
    pub how: Taken,
    pub replaced: Option<FormerToken>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// Not known before.
    Received,
    /// Issued to the account in Settings: its scope and its end stay as they are.
    TakenOver,
    /// Replaced before, and declared again while still accepted.
    Restored,
    Unchanged,
}

/// A token no longer declared, and until when it is accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormerToken {
    pub token: uuid::Uuid,
    pub owner: PrincipalId,
    pub account: PrincipalName,
    pub accepted_until: SystemTime,
}

#[derive(Debug, thiserror::Error)]
pub enum DeclaredTokensError {
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// Why an account took no token from its Secret, which leaves the ones it has as they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTaken {
    SecretMissing,
    SecretUnreadable(String),
    NoToken(NoTokenInSecret),
    /// The Secret of another account declared holds the same.
    Shared(PrincipalName),
    HeldByAnother,
    Revoked,
    Ended,
}

/// What applying the declared tokens came to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TokensApplied {
    pub taken: Vec<(DeclaredToken, TakenToken)>,
    pub let_go: Vec<FormerToken>,
    pub not_taken: Vec<(DeclaredToken, NotTaken)>,
}

/// Has each account in `declared` take the token its Secret holds, and those of `accounts` that
/// declare none let go of theirs. Each change is accounted for, and so is a revoked token found in a
/// Secret.
pub async fn take_declared_tokens(
    secrets: &impl PullSecrets,
    tokens: &impl DeclaredTokens,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    accounts: &[PrincipalName],
    declared: &[DeclaredToken],
) -> Result<TokensApplied, DeclaredTokensError> {
    let decision = authorisation
        .check(PrincipalId::SYSTEM, Action::Administer, Resource::install())
        .await?;
    let record = |code, owner, token| record(audit, &decision, code, owner, token);
    let mut applied = TokensApplied::default();
    for (declared, token) in each_its_own(read(secrets, declared).await) {
        let taking = match token {
            Ok(token) => tokens.take(&declared.account, &token).await?,
            Err(why) => {
                applied.not_taken.push((declared, why));
                continue;
            }
        };
        match taking {
            Taking::Taken(taken) => {
                if taken.how != Taken::Unchanged {
                    record(AuditCode::DeclaredTokenReceived, taken.owner, taken.token).await;
                }
                if let Some(former) = &taken.replaced {
                    let code = AuditCode::DeclaredTokenEndsInADay;
                    record(code, former.owner, former.token).await;
                }
                applied.taken.push((declared, taken));
            }
            Taking::Revoked { token, owner } => {
                record(AuditCode::DeclaredTokenRefused, owner, token).await;
                applied.not_taken.push((declared, NotTaken::Revoked));
            }
            Taking::Ended => applied.not_taken.push((declared, NotTaken::Ended)),
            Taking::HeldByAnother => applied.not_taken.push((declared, NotTaken::HeldByAnother)),
        }
    }
    let declaring_none: Vec<PrincipalName> = accounts
        .iter()
        .filter(|account| {
            !declared
                .iter()
                .any(|declared| declared.account == **account)
        })
        .cloned()
        .collect();
    applied.let_go = tokens.let_go(&declaring_none).await?;
    for former in &applied.let_go {
        let code = AuditCode::DeclaredTokenEndsInADay;
        record(code, former.owner, former.token).await;
    }
    Ok(applied)
}

type Read = (DeclaredToken, Result<TokenHash, NotTaken>);

async fn read(secrets: &impl PullSecrets, declared: &[DeclaredToken]) -> Vec<Read> {
    let mut read = Vec::with_capacity(declared.len());
    for declared in declared {
        let token = match secrets.read(&declared.secret).await {
            Ok(Some(text)) => token_in_pull_secret(&text, &declared.account)
                .map(|token| token.hash())
                .map_err(NotTaken::NoToken),
            Ok(None) => Err(NotTaken::SecretMissing),
            Err(PullSecretsUnavailable(why)) => Err(NotTaken::SecretUnreadable(why)),
        };
        read.push((declared.clone(), token));
    }
    read
}

/// Refuses a token read for two accounts to both.
fn each_its_own(read: Vec<Read>) -> Vec<Read> {
    let shared_with = |account: &PrincipalName, token: &TokenHash| {
        read.iter()
            .find(|(other, held)| other.account != *account && held.as_ref() == Ok(token))
            .map(|(other, _)| other.account.clone())
    };
    read.iter()
        .map(|(declared, token)| {
            let token =
                token
                    .clone()
                    .and_then(|token| match shared_with(&declared.account, &token) {
                        Some(other) => Err(NotTaken::Shared(other)),
                        None => Ok(token),
                    });
            (declared.clone(), token)
        })
        .collect()
}

/// Records the event; an audit write never fails the declaration.
async fn record(
    audit: &impl Audit,
    decision: &Decision,
    code: AuditCode,
    account: PrincipalId,
    token: uuid::Uuid,
) {
    let event = AuditEvent {
        code,
        artefact: None,
        principal: Some(account),
        waiver: None,
        token: Some(token),
        package: None,
        tag: None,
        version: None,
    };
    if let Err(error) = audit.record(decision, event).await {
        tracing::error!(%error, code = code.code(), "an event could not be audited");
    }
}
