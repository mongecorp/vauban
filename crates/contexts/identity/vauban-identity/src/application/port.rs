use std::collections::HashMap;
use std::future::Future;
use std::time::{Duration, SystemTime};

use vauban_identity_contract::{Action, AuditError, PrincipalId};

use super::{
    AccessError, Arrival, HeldAccess, HeldFactorKinds, Holder, RestoredAccess, SignedInPrincipal,
};
use crate::domain::{
    ClientEcosystem, ExternalIdentity, FactorName, Grant, InvitationHash, Passkey, Password,
    PasswordHash, PrincipalName, ProviderClaims, ProviderSignIn, ProviderStateHash,
    RecoveryCodeHash, RepositoryShape, ResetHash, SealedTotpSecret, SessionHash, SessionLifetime,
    ThrottleKey, ThrottlePolicy, TimeStep, TokenHash, TokenKind, TokenName, TokenScope, TokenTerms,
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

    /// Creates a service account, which holds no password and never signs in, unless the name was
    /// taken.
    fn create_service(
        &self,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<Option<Arrival>, IdentityStoreError>> + Send;

    /// The service account of that name, in use or not.
    fn service_named(
        &self,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<Option<PrincipalId>, IdentityStoreError>> + Send;

    /// The service account of that name, if it is in use.
    fn service_in_use(
        &self,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<Option<PrincipalId>, IdentityStoreError>> + Send;

    /// The principal of that name, person or service account.
    fn named(
        &self,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<Option<PrincipalId>, IdentityStoreError>> + Send;

    /// The install's service accounts, by name: those in use, and those the declaration took out of
    /// it.
    fn services(
        &self,
    ) -> impl Future<Output = Result<Vec<ListedServiceAccount>, IdentityStoreError>> + Send;
}

/// A service account, and what the declaration has to say of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedServiceAccount {
    pub name: PrincipalName,
    /// Listed by the access declaration, now or before, and not kept by hand.
    pub is_declared: bool,
    pub is_in_use: bool,
}

/// A principal as the install's list names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedPrincipal {
    pub name: PrincipalName,
    pub is_service_account: bool,
    /// A person whose access an administrator ended, and has not restored.
    pub has_access_ended: bool,
    /// A person who signs in here with a password, not through a provider.
    pub signs_in_with_a_password: bool,
}

/// The install's principals who joined it, their access ended or not, read in name order.
pub trait PrincipalDirectory: Send + Sync {
    /// At most `limit` principals named after `after`, or from the first when it is `None`; those
    /// whose access has ended alone when `is_ended_only`.
    fn listed_after(
        &self,
        after: Option<&str>,
        is_ended_only: bool,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<ListedPrincipal>, IdentityStoreError>> + Send;
}

/// Where tokens are kept, by owner; a revoked token keeps its row and its name.
pub trait Tokens: Send + Sync {
    /// Keeps a token, or answers `None` when its owner already holds one by that name; fails for
    /// an owner whose access has ended.
    fn mint(
        &self,
        terms: &TokenTerms,
        secret: &TokenHash,
    ) -> impl Future<Output = Result<Option<HeldToken>, IdentityStoreError>> + Send;

    fn owned_by(
        &self,
        owner: PrincipalId,
    ) -> impl Future<Output = Result<Vec<HeldToken>, IdentityStoreError>> + Send;

    /// Revokes the owner's live token; answers whether there was one to revoke.
    fn revoke(
        &self,
        owner: PrincipalId,
        token: uuid::Uuid,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;

    /// The live token whose secret hashes to `secret`: neither revoked nor expired.
    fn live_by_secret(
        &self,
        secret: &TokenHash,
    ) -> impl Future<Output = Result<Option<LiveToken>, IdentityStoreError>> + Send;

    /// The token `id` names, if it is still live.
    fn live(
        &self,
        token: uuid::Uuid,
    ) -> impl Future<Output = Result<Option<LiveToken>, IdentityStoreError>> + Send;
}

/// A token that may still be used: whose it is, and how far it reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveToken {
    pub id: uuid::Uuid,
    pub owner: PrincipalId,
    pub owner_name: PrincipalName,
    pub scope: TokenScope,
}

/// The repositories the registry declared, by name: what a token's scope names.
pub trait RepositoryDirectory: Send + Sync {
    fn id_of(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<uuid::Uuid>, IdentityStoreError>> + Send;

    fn name_of(
        &self,
        id: uuid::Uuid,
    ) -> impl Future<Output = Result<Option<String>, IdentityStoreError>> + Send;

    /// Every declared repository; none reached below another.
    fn declared(
        &self,
    ) -> impl Future<Output = Result<Vec<DeclaredRepository>, IdentityStoreError>> + Send;
}

/// A declared repository as its clients meet it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredRepository {
    pub id: uuid::Uuid,
    pub name: String,
    pub ecosystem: ClientEcosystem,
    pub shape: RepositoryShape,
    /// A virtual repository's members, in the order a pull resolves through them.
    pub members: Vec<DeclaredMember>,
    /// Still named by the declaration; one no longer named is kept read-only.
    pub is_in_service: bool,
}

/// A virtual repository's member, and the declared repository whose grants reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredMember {
    pub name: String,
    pub authority: uuid::Uuid,
    pub authority_name: String,
}

/// A token as kept: never its secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldToken {
    pub id: uuid::Uuid,
    pub name: TokenName,
    pub kind: TokenKind,
    pub scope: TokenScope,
    pub expires_at: SystemTime,
    pub revoked_at: Option<SystemTime>,
    /// The one its account's Secret held when the access declaration was last applied.
    pub is_declared: bool,
}

/// Where sessions are kept, found by the hash of their secret; none opens or is found for a
/// principal whose access has ended.
pub trait Sessions: Send + Sync {
    /// Opens a session that starts proven: its sign-in was its proof.
    fn open(
        &self,
        session: &SessionHash,
        principal: PrincipalId,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    /// Opens a session that has just completed its second step; like any session opened, it
    /// starts proven.
    fn open_after_second_step(
        &self,
        session: &SessionHash,
        principal: PrincipalId,
        proof: SecondStepProof,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    fn find(
        &self,
        session: &SessionHash,
    ) -> impl Future<Output = Result<Option<HeldSession>, IdentityStoreError>> + Send;

    /// Records that the session has just been proven again.
    fn mark_proven(
        &self,
        session: &SessionHash,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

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

/// Where sessions pending their second factor are kept, apart from sessions, found by the hash
/// of their secret.
pub trait PendingSessions: Send + Sync {
    fn open(
        &self,
        session: &SessionHash,
        principal: PrincipalId,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    fn find(
        &self,
        session: &SessionHash,
    ) -> impl Future<Output = Result<Option<HeldPendingSession>, IdentityStoreError>> + Send;

    fn close(
        &self,
        session: &SessionHash,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    /// Closes every pending session older than `age`; answers how many.
    fn close_older_than(
        &self,
        age: Duration,
    ) -> impl Future<Output = Result<u64, IdentityStoreError>> + Send;
}

#[derive(Debug, Clone)]
pub struct HeldPendingSession {
    pub principal: SignedInPrincipal,
    pub age: Duration,
}

/// Where passkeys are kept: their public key and signature counter, never a secret.
pub trait Passkeys: Send + Sync {
    fn enrolled(
        &self,
        principal: PrincipalId,
    ) -> impl Future<Output = Result<Vec<HeldPasskey>, IdentityStoreError>> + Send;

    /// Keeps the passkey the enrolment names; refused if any principal holds its credential.
    fn add(
        &self,
        enrolment: &Enrolment<'_>,
        passkey: &Passkey,
    ) -> impl Future<Output = Result<EnrolmentOutcome, IdentityStoreError>> + Send;

    /// Keeps the passkey as its last use left it, if `counter` moved on from the counter kept, or
    /// both are 0 for an authenticator that never counts; answers whether it did.
    fn record_use(
        &self,
        id: uuid::Uuid,
        passkey: &Passkey,
        counter: u32,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;

    /// Removes the principal's passkey of that id; answers whether it held one.
    fn remove(
        &self,
        principal: PrincipalId,
        id: uuid::Uuid,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;

    /// Names the principal's passkey of that id; answers whether it held one.
    fn rename(
        &self,
        principal: PrincipalId,
        id: uuid::Uuid,
        name: &FactorName,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;
}

#[derive(Debug, Clone)]
pub struct HeldPasskey {
    pub id: uuid::Uuid,
    pub name: Option<FactorName>,
    pub passkey: Passkey,
    pub enrolled_at: SystemTime,
}

/// Which passkey ceremony a session has in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyCeremonyKind {
    Registration,
    Authentication,
}

/// Where passkey ceremonies in flight are kept, one of each kind per session, until answered.
pub trait PasskeyCeremonies: Send + Sync {
    /// Keeps the ceremony's state in place of any of its kind the session had in flight.
    fn begin(
        &self,
        session: &SessionHash,
        principal: PrincipalId,
        kind: PasskeyCeremonyKind,
        state: &serde_json::Value,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    /// Removes the session's ceremony of that kind for the principal, answering its state and age.
    fn take(
        &self,
        session: &SessionHash,
        principal: PrincipalId,
        kind: PasskeyCeremonyKind,
    ) -> impl Future<Output = Result<Option<HeldPasskeyCeremony>, IdentityStoreError>> + Send;

    /// Closes every ceremony older than `age`; answers how many.
    fn close_older_than(
        &self,
        age: Duration,
    ) -> impl Future<Output = Result<u64, IdentityStoreError>> + Send;
}

#[derive(Debug, Clone)]
pub struct HeldPasskeyCeremony {
    pub state: serde_json::Value,
    pub age: Duration,
}

/// Which of its principal's factors one being enrolled may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolledAs {
    /// The first alone: refused to a principal that holds another.
    First,
    Any,
}

/// A factor to enrol for a principal. A first factor and its recovery codes are kept together or
/// not at all, and of several enrolled at once one alone is the first.
#[derive(Debug)]
pub struct Enrolment<'a> {
    pub principal: PrincipalId,
    pub factor: uuid::Uuid,
    pub enrolled_as: EnrolledAs,
    /// Kept in place of any the principal held, when the factor is its first.
    pub first_codes: &'a [RecoveryCodeHash],
}

/// How enrolling a factor ended; it is kept only as the first or a further one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolmentOutcome {
    First,
    Further,
    /// The principal holds another, and this one was to be its first.
    AnotherHeld,
    Refused,
}

/// Where a principal's recovery codes are kept, as hashes.
pub trait RecoveryCodes: Send + Sync {
    /// Keeps these codes in place of any the principal held.
    fn replace(
        &self,
        principal: PrincipalId,
        codes: &[RecoveryCodeHash],
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    fn left(
        &self,
        principal: PrincipalId,
    ) -> impl Future<Output = Result<u64, IdentityStoreError>> + Send;

    /// Uses up the principal's code of that hash; answers whether it held one.
    fn take(
        &self,
        principal: PrincipalId,
        code: &RecoveryCodeHash,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;
}

/// Where a principal's second factors are reset, all at once.
pub trait SecondFactorReset: Send + Sync {
    /// Removes every TOTP factor, passkey and recovery code the principal holds, and ends its
    /// sessions, pending or not, with their passkey ceremonies.
    fn reset(
        &self,
        principal: PrincipalId,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;
}

/// Where a person's access to the install is ended and restored.
pub trait PersonAccess: Send + Sync {
    /// Ends the active person's access, their sessions, tokens and reset link with it, at once;
    /// refused unless `by` still has theirs. No session or token opens for them afterwards.
    fn end(
        &self,
        name: &PrincipalName,
        by: PrincipalId,
    ) -> impl Future<Output = Result<PrincipalId, AccessError>> + Send;

    /// Gives the person access again, their password replaced by `password`, and keeps a reset
    /// link for one who signs in with a password; refused unless `by` still has theirs.
    fn restore(
        &self,
        name: &PrincipalName,
        by: PrincipalId,
        password: &PasswordHash,
        reset: &ResetHash,
    ) -> impl Future<Output = Result<RestoredAccess, AccessError>> + Send;

    /// The live sessions and tokens the person's access holds; none when no person has that name.
    fn held_by(
        &self,
        name: &PrincipalName,
        lifetime: SessionLifetime,
    ) -> impl Future<Output = Result<Option<HeldAccess>, IdentityStoreError>> + Send;

    fn has_ended(
        &self,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;
}

/// Whether the install requires a second factor of every local principal, or leaves it to each.
pub trait SecondFactorPolicy: Send + Sync {
    fn is_required(&self) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;
}

/// Where the install's second-factor policy is kept and changed.
pub trait SecondFactorPolicySwitch: SecondFactorPolicy {
    /// Requires a second factor of every local principal, or leaves it to each; answers whether
    /// the policy changed.
    fn set_required(
        &self,
        is_required: bool,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;

    /// Requires a second factor of every local principal unless the policy was ever decided;
    /// answers whether that changed it.
    fn require_unless_decided(
        &self,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;
}

/// Where TOTP factors are kept, each with its secret sealed; one enrolled once its first code is
/// confirmed.
pub trait TotpFactors: Send + Sync {
    /// Keeps a factor awaiting its first code, in place of any the principal had awaiting.
    fn await_confirmation(
        &self,
        principal: PrincipalId,
        factor: uuid::Uuid,
        secret: &SealedTotpSecret,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    fn awaiting(
        &self,
        principal: PrincipalId,
        factor: uuid::Uuid,
    ) -> impl Future<Output = Result<Option<SealedTotpSecret>, IdentityStoreError>> + Send;

    /// Enrols the awaiting factor the enrolment names, `step` counted as used; refused if it was
    /// not awaiting.
    fn confirm(
        &self,
        enrolment: &Enrolment<'_>,
        step: TimeStep,
    ) -> impl Future<Output = Result<EnrolmentOutcome, IdentityStoreError>> + Send;

    fn enrolled(
        &self,
        principal: PrincipalId,
    ) -> impl Future<Output = Result<Vec<EnrolledTotp>, IdentityStoreError>> + Send;

    /// Counts `step` as used, unless it or a later one already is; answers whether it did.
    fn use_step(
        &self,
        factor: uuid::Uuid,
        step: TimeStep,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;

    /// Removes the principal's factor, enrolled or awaiting; answers whether there was one.
    fn remove(
        &self,
        principal: PrincipalId,
        factor: uuid::Uuid,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;

    /// Names the principal's factor; answers whether it held one.
    fn rename(
        &self,
        principal: PrincipalId,
        factor: uuid::Uuid,
        name: &FactorName,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;

    /// Every factor whose secret is sealed under another key than `key_id`.
    fn sealed_under_another_key(
        &self,
        key_id: &str,
    ) -> impl Future<Output = Result<Vec<(uuid::Uuid, SealedTotpSecret)>, IdentityStoreError>> + Send;

    /// Replaces the factor's sealed secret, unless it is no longer `was`; answers whether it did.
    fn reseal(
        &self,
        factor: uuid::Uuid,
        was: &SealedTotpSecret,
        sealed: &SealedTotpSecret,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledTotp {
    pub id: uuid::Uuid,
    pub name: Option<FactorName>,
    pub secret: SealedTotpSecret,
    pub last_used: Option<TimeStep>,
    pub enrolled_at: SystemTime,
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

/// Where grants are kept: the repository ACL and the install's administrators.
pub trait Grants: Send + Sync {
    /// Whether each of `grants` is held, in the order asked.
    fn held(
        &self,
        grants: &[Grant],
    ) -> impl Future<Output = Result<Vec<bool>, IdentityStoreError>> + Send;

    /// Gives `grant` for good: no declaration takes it back, whether it gave it first or not.
    fn give(&self, grant: &Grant) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    fn is_service_account(
        &self,
        principal: PrincipalId,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;

    fn take_back(
        &self,
        grant: &Grant,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    /// Makes the grants held on `repository` exactly those declared, in one step: gives what is new
    /// and takes back what is no longer declared. What is declared to a name no account in use holds
    /// awaits it. Answers the names nobody holds.
    fn declare(
        &self,
        repository: uuid::Uuid,
        declared: &[(Action, Holder)],
    ) -> impl Future<Output = Result<Vec<String>, IdentityStoreError>> + Send;

    /// Makes the install's grants that a declaration gave exactly those `declared` to people whose
    /// account is active, by name, in one step; a grant given for good is neither given again nor
    /// taken back.
    fn declare_install(
        &self,
        declared: &[(Action, String)],
    ) -> impl Future<Output = Result<InstallGrantChanges, IdentityStoreError>> + Send;

    /// Forgets what awaits a name on any repository but `declared`.
    fn forget_awaited_beyond(
        &self,
        declared: &[uuid::Uuid],
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    /// The repositories on which any of `holders` is granted `action`.
    fn repositories_granted(
        &self,
        holders: &[PrincipalId],
        action: Action,
    ) -> impl Future<Output = Result<Vec<uuid::Uuid>, IdentityStoreError>> + Send;
}

/// What declaring the install's grants changed, and the names it gives to that no active person
/// holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallGrantChanges {
    pub given: Vec<InstallGrantChange>,
    pub taken_back: Vec<InstallGrantChange>,
    pub unheld: Vec<String>,
}

/// A right on the install given to, or taken back from, the principal of that name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallGrantChange {
    pub action: Action,
    pub principal: PrincipalId,
    pub name: String,
}

impl InstallGrantChange {
    /// The right, as said to whoever applies the declaration.
    pub fn right(&self) -> &'static str {
        match self.action {
            Action::Administer => "administer the install",
            _ => "set the install's policy",
        }
    }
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
    /// How long ago the session was last proven: signed in, or proven again since.
    pub proven_age: Option<Duration>,
    /// Which kinds of second factor its principal holds now.
    pub held_factors: HeldFactorKinds,
    /// Whether the principal was first seen through the identity provider, whose second factors
    /// are its own.
    pub is_provider_principal: bool,
    /// The invitation to enrol again, while the session began with a recovery code and no factor
    /// has been enrolled since.
    pub re_enrolment: Option<ReEnrolment>,
}

/// What completed a session's second step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondStepProof {
    Factor,
    RecoveryCode,
}

/// An invitation to enrol a factor again, after signing in with a recovery code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReEnrolment {
    pub recovery_codes_left: u64,
}

#[derive(Debug, thiserror::Error)]
#[error("the identity store failed: {0}")]
pub struct IdentityStoreError(pub String);

/// Where invitations are kept, each with the pre-activated principal it was issued for.
pub trait Invitations: Send + Sync {
    /// Creates the pre-activated principal and its invitation, or answers `None` when the name
    /// is taken.
    fn issue(
        &self,
        name: &PrincipalName,
        invited_by: PrincipalId,
        secret: &InvitationHash,
        lifetime: Duration,
    ) -> impl Future<Output = Result<Option<PrincipalId>, IdentityStoreError>> + Send;

    /// The invitations that may still be accepted.
    fn pending(
        &self,
    ) -> impl Future<Output = Result<Vec<PendingInvitation>, IdentityStoreError>> + Send;

    /// Deletes the pre-activated principal invited by that name, if there is one.
    fn withdraw(
        &self,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<Option<PrincipalId>, IdentityStoreError>> + Send;

    /// The live invitation whose secret hashes to `secret`.
    fn open(
        &self,
        secret: &InvitationHash,
    ) -> impl Future<Output = Result<Option<OpenInvitation>, IdentityStoreError>> + Send;

    /// Consumes the live invitation, sets the password and activates the principal, at once;
    /// answers nobody when the invitation was already consumed or has expired.
    fn accept(
        &self,
        secret: &InvitationHash,
        password: &PasswordHash,
    ) -> impl Future<Output = Result<Option<Arrival>, IdentityStoreError>> + Send;

    /// Deletes every expired invitation with its principal; answers how many.
    fn forget_expired(&self) -> impl Future<Output = Result<u64, IdentityStoreError>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingInvitation {
    pub name: PrincipalName,
    pub expires_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenInvitation {
    pub principal: PrincipalId,
    pub name: PrincipalName,
    pub invited_by: PrincipalId,
}

/// Where reset links are kept, one per person who signs in with a password.
pub trait PasswordResets: Send + Sync {
    /// Keeps a reset link for the active person of that name who signs in with a password here,
    /// replacing any earlier one; answers whom it is for and when it expires, `None` for anyone
    /// else.
    fn issue(
        &self,
        name: &PrincipalName,
        issued_by: PrincipalId,
        secret: &ResetHash,
        lifetime: Duration,
    ) -> impl Future<Output = Result<Option<(PrincipalId, SystemTime)>, IdentityStoreError>> + Send;

    /// The reset links that may still be used.
    fn pending(&self)
    -> impl Future<Output = Result<Vec<PendingReset>, IdentityStoreError>> + Send;

    /// Deletes the reset link issued for that name, if there is one.
    fn withdraw(
        &self,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<Option<PrincipalId>, IdentityStoreError>> + Send;

    /// The live reset link whose secret hashes to `secret`.
    fn open(
        &self,
        secret: &ResetHash,
    ) -> impl Future<Output = Result<Option<OpenReset>, IdentityStoreError>> + Send;

    /// Consumes the live reset link, sets the password and ends every session of the person, at
    /// once; answers `false` when the link was already used or has expired.
    fn reset(
        &self,
        secret: &ResetHash,
        password: &PasswordHash,
    ) -> impl Future<Output = Result<bool, IdentityStoreError>> + Send;

    /// Deletes every expired reset link; answers how many.
    fn forget_expired(&self) -> impl Future<Output = Result<u64, IdentityStoreError>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReset {
    pub name: PrincipalName,
    pub expires_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenReset {
    pub principal: PrincipalId,
    pub name: PrincipalName,
    pub issued_by: PrincipalId,
    pub expires_at: SystemTime,
}

/// Whether sign-up is open, and who opened it.
pub trait SignUpSwitch: Send + Sync {
    /// The administrator who opened sign-up; none while it is closed.
    fn opened_by(
        &self,
    ) -> impl Future<Output = Result<Option<PrincipalId>, IdentityStoreError>> + Send;
}

/// Where sign-up's switch and its pending requests are kept.
pub trait SignUps: SignUpSwitch {
    fn open(&self, by: PrincipalId) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    fn close(&self) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    /// Files a request as a pre-activated principal holding its password, unless the name is
    /// taken or `ceiling` requests are already pending.
    fn file(
        &self,
        name: &PrincipalName,
        password: &PasswordHash,
        ceiling: u32,
    ) -> impl Future<Output = Result<Filing, IdentityStoreError>> + Send;

    /// The pending requests, oldest first, each with what the declaration grants its name.
    fn pending(
        &self,
    ) -> impl Future<Output = Result<Vec<PendingRequest>, IdentityStoreError>> + Send;

    /// Activates the principal the pending request by that name filed, if there is one.
    fn approve(
        &self,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<Option<Arrival>, IdentityStoreError>> + Send;

    /// Deletes the pending request by that name with its principal, if there is one.
    fn decline(
        &self,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<Option<PrincipalId>, IdentityStoreError>> + Send;

    /// Deletes every request pending longer than `age` with its principal; answers how many.
    fn forget_older_than(
        &self,
        age: Duration,
    ) -> impl Future<Output = Result<u64, IdentityStoreError>> + Send;
}

/// How filing a request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filing {
    Filed(PrincipalId),
    NameTaken,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRequest {
    pub name: PrincipalName,
    pub requested_at: SystemTime,
    /// By repository, then in the order actions are declared.
    pub awaited: Vec<AwaitedGrant>,
}

/// What the declaration grants to a name no account in use holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwaitedGrant {
    pub repository: uuid::Uuid,
    pub action: Action,
}

/// A corpus of passwords known from breaches, asked whether it holds one.
pub trait BreachedPasswords: Send + Sync {
    /// Whether the corpus holds `password`; none when it could not be asked in time.
    fn is_breached(&self, password: &Password) -> impl Future<Output = Option<bool>> + Send;
}

/// Where principals first seen through the identity provider are kept, found by who it says
/// they are.
pub trait ProviderPrincipals: Send + Sync {
    fn find(
        &self,
        identity: &ExternalIdentity,
    ) -> impl Future<Output = Result<Option<ProviderPrincipal>, IdentityStoreError>> + Send;

    /// Creates an active principal keyed by the identity, unless another principal holds the name.
    fn create(
        &self,
        identity: &ExternalIdentity,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<ProviderCreation, IdentityStoreError>> + Send;
}

/// A principal first seen through the identity provider, and whether it may sign in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderPrincipal {
    pub principal: SignedInPrincipal,
    pub is_active: bool,
}

/// How creating a principal through the identity provider ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderCreation {
    Created(Arrival),
    NameHeldBy(PrincipalId),
}

/// Where sign-ins through the identity provider wait for the browser to return, by their state.
pub trait ProviderSignIns: Send + Sync {
    fn begin(
        &self,
        sign_in: &ProviderSignIn,
    ) -> impl Future<Output = Result<(), IdentityStoreError>> + Send;

    /// Takes the sign-in the state names, so a state is used once.
    fn take(
        &self,
        state: &ProviderStateHash,
    ) -> impl Future<Output = Result<Option<HeldProviderSignIn>, IdentityStoreError>> + Send;

    /// Closes every sign-in older than `age`; answers how many.
    fn close_older_than(
        &self,
        age: Duration,
    ) -> impl Future<Output = Result<u64, IdentityStoreError>> + Send;
}

#[derive(Clone)]
pub struct HeldProviderSignIn {
    pub nonce: String,
    pub pkce_verifier: String,
    pub age: Duration,
}

impl std::fmt::Debug for HeldProviderSignIn {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HeldProviderSignIn")
            .field("age", &self.age)
            .finish_non_exhaustive()
    }
}

/// The external identity provider the install signs people in through.
pub trait IdentityProvider: Send + Sync {
    /// Where the browser signs in at the provider, bound to `sign_in`; asked again even when
    /// the provider remembers the person, if `is_reauthentication`.
    fn authorisation_url(
        &self,
        sign_in: &ProviderSignIn,
        is_reauthentication: bool,
    ) -> impl Future<Output = Result<String, ProviderError>> + Send;

    /// Exchanges the code, and answers the ID token's claims once the token is checked in full.
    fn verified_claims(
        &self,
        code: &str,
        sign_in: &ProviderSignIn,
    ) -> impl Future<Output = Result<ProviderClaims, ProviderError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("the identity provider could not be reached: {0}")]
    Unreachable(String),
    #[error("the identity provider's ID token was refused: {0}")]
    TokenRefused(String),
}

/// An audit record as kept: references and enumerated codes only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptRecord {
    pub id: uuid::Uuid,
    pub recorded_at: time::OffsetDateTime,
    pub actor: uuid::Uuid,
    pub authority: uuid::Uuid,
    pub delegation: Vec<uuid::Uuid>,
    pub token: Option<uuid::Uuid>,
    pub action: String,
    pub code: String,
    pub outcome: String,
    pub repository: Option<uuid::Uuid>,
    pub artefact: Option<String>,
    pub principal: Option<uuid::Uuid>,
    pub waiver: Option<uuid::Uuid>,
    pub decision_reference: Option<String>,
    pub package: Option<String>,
    pub tag: Option<String>,
    pub version: Option<String>,
}

/// Where a page of the record ends: its last record's moment, then its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordPlace {
    pub recorded_at: time::OffsetDateTime,
    pub id: uuid::Uuid,
}

/// Which records to read, by reference; each field left empty reads them all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordFilter {
    pub actor: Option<uuid::Uuid>,
    pub action: Option<String>,
    pub outcome: Option<String>,
    pub target: Option<RecordTarget>,
    pub from: Option<time::OffsetDateTime>,
    pub to: Option<time::OffsetDateTime>,
}

/// What a record may be about: any one of these it names matches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordTarget {
    pub repository: Option<uuid::Uuid>,
    pub artefact: Option<String>,
    pub principal: Option<uuid::Uuid>,
    pub waiver: Option<uuid::Uuid>,
}

/// The audit record, read as the audit writer, which may read what it wrote.
pub trait AuditRecords: Send + Sync {
    /// Newest first, after `place` when given, at most `limit`.
    fn page(
        &self,
        filter: &RecordFilter,
        after: Option<RecordPlace>,
        limit: i64,
    ) -> impl Future<Output = Result<Vec<KeptRecord>, AuditError>> + Send;
}

/// What the audit record's references to principals and tokens are named now.
pub trait AuditNames: Send + Sync {
    fn principal_named(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<uuid::Uuid>, IdentityStoreError>> + Send;

    fn principals(
        &self,
        ids: &[uuid::Uuid],
    ) -> impl Future<Output = Result<HashMap<uuid::Uuid, String>, IdentityStoreError>> + Send;

    /// Revoked tokens included: they keep their name.
    fn tokens(
        &self,
        ids: &[uuid::Uuid],
    ) -> impl Future<Output = Result<HashMap<uuid::Uuid, String>, IdentityStoreError>> + Send;
}
