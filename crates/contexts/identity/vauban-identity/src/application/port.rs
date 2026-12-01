use std::future::Future;
use std::time::Duration;

use vauban_identity_contract::PrincipalId;

use super::SignedInPrincipal;
use crate::domain::{
    Grant, Password, PasswordHash, PrincipalName, SessionHash, SessionLifetime, ThrottleKey,
    ThrottlePolicy,
};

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

    /// Closes every session past `lifetime`; answers how many.
    fn close_ended(
        &self,
        lifetime: SessionLifetime,
    ) -> impl Future<Output = Result<u64, IdentityStoreError>> + Send;
}

/// The memory-hard hash passwords are stored and checked with, at a bounded concurrency.
pub trait Passwords: Send + Sync {
    fn hash(
        &self,
        password: &Password,
    ) -> impl Future<Output = Result<PasswordHash, PasswordsBusy>> + Send;

    /// Checks `password` against `stored`; with nothing stored, spends the same time and refuses.
    fn verify(
        &self,
        password: &Password,
        stored: Option<&PasswordHash>,
    ) -> impl Future<Output = Result<bool, PasswordsBusy>> + Send;
}

/// Where sign-in attempts are counted, per key, across every replica.
pub trait SignInThrottle: Send + Sync {
    /// Counts an attempt against `key`, unless it must wait; answers the wait if it must.
    fn attempt(
        &self,
        key: &ThrottleKey,
        policy: &ThrottlePolicy,
    ) -> impl Future<Output = Result<Option<Duration>, IdentityStoreError>> + Send;

    /// Takes back one attempt counted against `key`.
    fn refund(
        &self,
        key: &ThrottleKey,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    /// Forgets every attempt counted against `key`.
    fn forgive(
        &self,
        key: &ThrottleKey,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    /// Forgets every key with no attempt for `quiet_period` and no wait left; answers how many.
    fn forget_quiet(
        &self,
        quiet_period: Duration,
    ) -> impl Future<Output = Result<u64, IdentityStoreError>> + Send;
}

/// Where grants are kept: the repository ACL and the install's administrators (VADR-017).
pub trait Grants: Send + Sync {
    /// Whether any of `grants` is held.
    fn hold_any(
        &self,
        grants: &[Grant],
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;

    fn give(&self, grant: &Grant) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    fn take_back(
        &self,
        grant: &Grant,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;
}

/// Every password check is in use; the caller may try again shortly.
#[derive(Debug, thiserror::Error)]
#[error("every password check is in use")]
pub struct PasswordsBusy;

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
