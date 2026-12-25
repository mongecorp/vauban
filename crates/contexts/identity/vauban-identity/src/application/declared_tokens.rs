//! The tokens a declaration has service accounts take from a Secret. What the declaration or the
//! Secret gets wrong is refused before anything is applied; a Secret or a token that is gone is
//! refused by itself, once the rest is applied, so that it holds back no right taken away.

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

#[derive(Debug, thiserror::Error)]
#[error("the Secret `{secret}` cannot be read: {why}; nothing applied")]
pub struct PullSecretsUnavailable {
    pub secret: SecretName,
    pub why: String,
}

/// The tokens declared accounts hold from a Secret, found by the hash of their secret.
pub trait DeclaredTokens: Send + Sync {
    /// Whose the token is, live or not; none where it is not known yet.
    fn owner_of(
        &self,
        token: &TokenHash,
    ) -> impl Future<Output = Result<Option<PrincipalName>, IdentityStoreError>> + Send;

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
    #[error(
        "the Secret `{secret}`, which service account `{account}` takes its token from, {why}; \
         nothing applied"
    )]
    Secret {
        account: PrincipalName,
        secret: SecretName,
        why: NoTokenInSecret,
    },
    #[error(
        "the service accounts `{0}` and `{1}` take the same token from their Secrets, and each needs \
         its own; nothing applied"
    )]
    Shared(PrincipalName, PrincipalName),
    #[error(
        "the Secret `{secret}` gives service account `{account}` a token another principal already \
         holds; make a new one; nothing applied"
    )]
    HeldByAnother {
        account: PrincipalName,
        secret: SecretName,
    },
    #[error(transparent)]
    Unavailable(#[from] PullSecretsUnavailable),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// A declared account and the token its Secret holds; none where the Secret is missing or empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadToken {
    pub declared: DeclaredToken,
    pub token: Option<TokenHash>,
}

/// Reads the token of each account in `declared`, refusing them all where one could never be used.
pub async fn read_declared_tokens(
    secrets: &impl PullSecrets,
    tokens: &impl DeclaredTokens,
    declared: &[DeclaredToken],
) -> Result<Vec<ReadToken>, DeclaredTokensError> {
    let mut read: Vec<ReadToken> = Vec::with_capacity(declared.len());
    for declared in declared {
        let DeclaredToken { account, secret } = declared;
        let Some(text) = secrets.read(secret).await? else {
            read.push(ReadToken {
                declared: declared.clone(),
                token: None,
            });
            continue;
        };
        let token = token_in_pull_secret(&text, account)
            .map_err(|why| DeclaredTokensError::Secret {
                account: account.clone(),
                secret: secret.clone(),
                why,
            })?
            .hash();
        if let Some(other) = read.iter().find(|one| one.token.as_ref() == Some(&token)) {
            let first = other.declared.account.clone();
            return Err(DeclaredTokensError::Shared(first, account.clone()));
        }
        if tokens
            .owner_of(&token)
            .await?
            .is_some_and(|owner| owner != *account)
        {
            return Err(DeclaredTokensError::HeldByAnother {
                account: account.clone(),
                secret: secret.clone(),
            });
        }
        read.push(ReadToken {
            declared: declared.clone(),
            token: Some(token),
        });
    }
    Ok(read)
}

/// Why an account did not take the token its Secret holds, which leaves the one it uses as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotTaken {
    SecretMissing,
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

/// Has each account take the token read for it, and those of `accounts` that declare none let go of
/// theirs. Each change is accounted for, and so is a revoked token found in a Secret.
pub async fn take_declared_tokens(
    tokens: &impl DeclaredTokens,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    accounts: &[PrincipalName],
    read: Vec<ReadToken>,
) -> Result<TokensApplied, DeclaredTokensError> {
    let decision = authorisation
        .check(PrincipalId::SYSTEM, Action::Administer, Resource::install())
        .await?;
    let record = |code, owner, token| record(audit, &decision, code, owner, token);
    let declaring_none: Vec<PrincipalName> = accounts
        .iter()
        .filter(|account| !read.iter().any(|read| read.declared.account == **account))
        .cloned()
        .collect();
    let mut applied = TokensApplied::default();
    for ReadToken { declared, token } in read {
        let Some(token) = token else {
            applied.not_taken.push((declared, NotTaken::SecretMissing));
            continue;
        };
        match tokens.take(&declared.account, &token).await? {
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
        }
    }
    applied.let_go = tokens.let_go(&declaring_none).await?;
    for former in &applied.let_go {
        let code = AuditCode::DeclaredTokenEndsInADay;
        record(code, former.owner, former.token).await;
    }
    Ok(applied)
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
