use std::future::Future;
use std::time::Duration;

use vauban_identity_contract::PrincipalId;

use super::SignedInPrincipal;
use crate::domain::{Password, PasswordHash, PrincipalName, SessionHash};

/// Where principals and their password credentials are kept, found by name.
pub trait Principals: Send + Sync {
    fn credential(
        &self,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<Option<HeldCredential>, IdentityStoreError>> + Send;

    /// Creates the principal unless one of that name exists; answers whether it did.
    fn create(
        &self,
        name: &PrincipalName,
        password: &PasswordHash,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;
}

/// Where sessions are kept, found by the hash of their secret.
pub trait Sessions: Send + Sync {
    fn open(
        &self,
        session: &SessionHash,
        principal: PrincipalId,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    fn find(
        &self,
        session: &SessionHash,
    ) -> impl Future<Output = Result<Option<HeldSession>, IdentityStoreError>> + Send;

    /// Restarts the session's idle limit from now.
    fn extend(
        &self,
        session: &SessionHash,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    fn close(
        &self,
        session: &SessionHash,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;
}

/// The memory-hard hash passwords are stored and checked with.
pub trait Passwords: Send + Sync {
    fn hash(
        &self,
        password: &Password,
    ) -> impl Future<Output = Result<PasswordHash, IdentityStoreError>> + Send;

    /// Checks `password` against `stored`; with nothing stored, spends the same time and refuses.
    fn verify(
        &self,
        password: &Password,
        stored: Option<&PasswordHash>,
    ) -> impl Future<Output = bool> + Send;
}

#[derive(Debug, Clone)]
pub struct HeldCredential {
    pub principal: PrincipalId,
    pub password: PasswordHash,
}

#[derive(Debug, Clone)]
pub struct HeldSession {
    pub principal: SignedInPrincipal,
    pub age: Duration,
    pub idle: Duration,
}

#[derive(Debug, thiserror::Error)]
#[error("the identity store failed: {0}")]
pub struct IdentityStoreError(pub String);
