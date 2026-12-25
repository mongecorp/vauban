//! `/api/session`: the web session the SPA signs in to.

mod access;
mod audit;
mod cookie;
mod enrolment;
mod invitations;
mod never_stored;
mod passkey_sign_in;
mod password_resets;
mod principals;
mod provider_sign_in;
mod recovery_code;
mod registry_token;
mod second_factor_policy;
mod second_factor_reset;
mod second_factors;
mod session;
mod session_caller;
mod session_proof;
mod sign_up;
mod tokens;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post, put};
use utoipa::OpenApi;
use vauban_identity_contract::{Audit, Authorisation, Reach};

pub use audit::AUDIT;
pub use invitations::{
    ACCEPTANCES as INVITATION_ACCEPTANCES, AcceptInvitation, INVITATIONS, InvitationView,
    InvitationsView, Invite, IssuedInvitationView, WeakPasswordProblem,
};
pub use passkey_sign_in::{PasskeyAssertion, PasskeyChallengeView};
pub use password_resets::{
    IssueResetLink, IssuedResetLinkView, LookUpResetLink, PASSWORD_RESET_LOOKUPS,
    PASSWORD_RESET_USES, PASSWORD_RESETS, ResetLinkFoundView, ResetLinkView, ResetLinksView,
    ResetPassword,
};
pub use principals::{PATH as PRINCIPALS, PrincipalAffordances, PrincipalView, PrincipalsView};
pub use provider_sign_in::CALLBACK as PROVIDER_SIGN_IN_CALLBACK;
pub use recovery_code::TypedRecoveryCode;
pub use second_factor_policy::{
    ChangeSecondFactorPolicy, PATH as SECOND_FACTOR_POLICY, SecondFactorPolicyView,
};
pub use second_factors::{
    ChangeRefusedView, EnrolledPasskeyView, FactorNameBody, IssuedRecoveryCodesView,
    PasskeyCredential, PasskeyRegistrationView, PasskeyView, ProofAffordances, ProofRequiredView,
    SecondFactorsView, TotpCode, TotpEnrolmentView, TotpFactorView,
};
pub use session::{
    Affordance, NoSessionView, PendingSessionView, Problem, ReEnrolmentView,
    SecondFactorAffordances, SecondFactorDueView, SecondFactorEnrolmentAffordances,
    SecondFactorEnrolmentDueView, SessionAffordances, SessionPrincipal, SessionView, SignIn,
    SignedOutAffordances, SignedOutView,
};
pub use session_caller::SessionCaller;
pub use session_proof::SessionProofBody;
pub use sign_up::{
    REQUESTS as SIGN_UP_REQUESTS, RequestSignUp, SignUpRequestView, SignUpRequestsView,
    SwitchSignUp,
};
pub use tokens::{
    CreateServiceAccount, MintToken, MintedTokenView, PersonalTokensView, ReachableView,
    SERVICE_ACCOUNTS, ScopeAction, ScopeEntry, ServiceAccountView, ServiceAccountsView, TokenView,
    TokensView,
};
pub use vauban_public_origin::{InvalidTrustedProxy, TrustedProxies};

use crate::application::{
    AuditNames, AuditRecords, BreachedPasswords, IdentityProvider, IdentityStoreError, Invitations,
    NoSecondFactors, PasskeyCeremonies, Passkeys, PasswordResets, Passwords, PendingSessions,
    PersonAccess, PrincipalDirectory, Principals, ProviderPrincipals, ProviderSignIns,
    RecoveryCodes, RepositoryDirectory, SecondFactorPolicy, SecondFactorPolicySwitch,
    SecondFactorReset, Sessions, SignInThrottle, SignUpSwitch, SignUps, Tokens, TotpFactors,
};
use crate::domain::{PasskeyRelyingParty, RegistryHost, SessionLifetime, TotpKeyring};
use crate::infrastructure::breached_passwords::NoBreachCheck;
use crate::infrastructure::registry_token::SigningKeys;

/// What the session routes need: where principals, sessions and attempts are kept, how long a
/// session lives, which proxies name the client, whether a signed-out visitor is offered
/// sign-up, and where second factors and the sessions pending them are kept.
pub struct SessionApi<
    P,
    S,
    H,
    T,
    U = NoSignUp,
    Q = NoSecondFactors,
    F = NoSecondFactors,
    K = NoSecondFactors,
    X = NoSecondFactors,
> {
    principals: P,
    sessions: S,
    passwords: H,
    throttle: T,
    lifetime: SessionLifetime,
    proxies: TrustedProxies,
    sign_up: U,
    pending: Q,
    totp: F,
    passkeys: K,
    keyring: TotpKeyring,
    policy: X,
    offers_provider_sign_in: bool,
}

/// An install that offers no sign-up.
pub struct NoSignUp;

impl SignUpSwitch for NoSignUp {
    async fn opened_by(
        &self,
    ) -> Result<Option<vauban_identity_contract::PrincipalId>, IdentityStoreError> {
        Ok(None)
    }
}

impl<P, S, H, T> SessionApi<P, S, H, T> {
    pub fn new(
        principals: P,
        sessions: S,
        passwords: H,
        throttle: T,
        lifetime: SessionLifetime,
        proxies: TrustedProxies,
    ) -> Self {
        Self {
            principals,
            sessions,
            passwords,
            throttle,
            lifetime,
            proxies,
            sign_up: NoSignUp,
            pending: NoSecondFactors,
            totp: NoSecondFactors,
            passkeys: NoSecondFactors,
            keyring: TotpKeyring::empty(),
            policy: NoSecondFactors,
            offers_provider_sign_in: false,
        }
    }
}

impl<P, S, H, T, U, Q, F, K, X> SessionApi<P, S, H, T, U, Q, F, K, X> {
    /// Offers a signed-out visitor to sign in through the install's identity provider.
    pub fn offering_provider_sign_in(self) -> Self {
        Self {
            offers_provider_sign_in: true,
            ..self
        }
    }
}

impl<P, S, H, T, Q, F, K, X> SessionApi<P, S, H, T, NoSignUp, Q, F, K, X> {
    /// Offers sign-up to a signed-out visitor while `sign_up` says it is open.
    pub fn offering_sign_up<U>(self, sign_up: U) -> SessionApi<P, S, H, T, U, Q, F, K, X> {
        SessionApi {
            principals: self.principals,
            sessions: self.sessions,
            passwords: self.passwords,
            throttle: self.throttle,
            lifetime: self.lifetime,
            proxies: self.proxies,
            sign_up,
            pending: self.pending,
            totp: self.totp,
            passkeys: self.passkeys,
            keyring: self.keyring,
            policy: self.policy,
            offers_provider_sign_in: self.offers_provider_sign_in,
        }
    }
}

impl<P, S, H, T, U> SessionApi<P, S, H, T, U> {
    /// Leaves the session of a principal holding a second factor pending it, kept in `pending`
    /// until a factor kept in `totp`, opened with `keyring`, or in `passkeys` completes it.
    pub fn challenging_second_factors<Q, F, K>(
        self,
        pending: Q,
        totp: F,
        passkeys: K,
        keyring: TotpKeyring,
    ) -> SessionApi<P, S, H, T, U, Q, F, K> {
        SessionApi {
            principals: self.principals,
            sessions: self.sessions,
            passwords: self.passwords,
            throttle: self.throttle,
            lifetime: self.lifetime,
            proxies: self.proxies,
            sign_up: self.sign_up,
            pending,
            totp,
            passkeys,
            keyring,
            policy: self.policy,
            offers_provider_sign_in: self.offers_provider_sign_in,
        }
    }
}

impl<P, S, H, T, U, Q, F, K> SessionApi<P, S, H, T, U, Q, F, K> {
    /// Leaves the session of a principal holding no second factor pending its enrolment while
    /// `policy` requires one of every principal.
    pub fn following_second_factor_policy<X>(
        self,
        policy: X,
    ) -> SessionApi<P, S, H, T, U, Q, F, K, X> {
        SessionApi {
            principals: self.principals,
            sessions: self.sessions,
            passwords: self.passwords,
            throttle: self.throttle,
            lifetime: self.lifetime,
            proxies: self.proxies,
            sign_up: self.sign_up,
            pending: self.pending,
            totp: self.totp,
            passkeys: self.passkeys,
            keyring: self.keyring,
            policy,
            offers_provider_sign_in: self.offers_provider_sign_in,
        }
    }
}

/// Bytes of request body a session route reads: a name and a password, with room to spare.
const SIGN_IN_BODY_LIMIT: usize = 8 * 1024;

/// The session routes. The server must be run with `ConnectInfo<SocketAddr>`, which sign-in
/// throttles by.
pub fn router<P, S, H, T, U, Q, F, K, X>(api: SessionApi<P, S, H, T, U, Q, F, K, X>) -> Router
where
    P: Principals + 'static,
    S: Sessions + 'static,
    H: Passwords + 'static,
    T: SignInThrottle + 'static,
    U: SignUpSwitch + 'static,
    Q: PendingSessions + 'static,
    F: TotpFactors + 'static,
    K: Passkeys + 'static,
    X: SecondFactorPolicy + 'static,
{
    Router::new()
        .route(
            session::PATH,
            post(session::sign_in::<P, S, H, T, U, Q, F, K, X>)
                .get(session::read::<P, S, H, T, U, Q, F, K, X>)
                .delete(session::sign_out::<P, S, H, T, U, Q, F, K, X>),
        )
        .route(
            session::TOTP,
            post(session::verify_totp::<P, S, H, T, U, Q, F, K, X>),
        )
        .layer(DefaultBodyLimit::max(SIGN_IN_BODY_LIMIT))
        .with_state(Arc::new(api))
}

/// What signing in through the identity provider needs: the provider, where its principals and
/// the sign-ins awaiting their return are kept, where sessions open, the second-factor policy,
/// and where the sign-in is decided and recorded.
pub struct ProviderSignInApi<I, P, R, S, X, Z, A> {
    provider: I,
    principals: P,
    sign_ins: R,
    sessions: S,
    policy: X,
    authorisation: Z,
    audit: A,
    required_context: Option<String>,
}

impl<I, P, R, S, X, Z, A> ProviderSignInApi<I, P, R, S, X, Z, A> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        provider: I,
        principals: P,
        sign_ins: R,
        sessions: S,
        policy: X,
        authorisation: Z,
        audit: A,
    ) -> Self {
        Self {
            provider,
            principals,
            sign_ins,
            sessions,
            policy,
            authorisation,
            audit,
            required_context: None,
        }
    }

    /// Takes the `acr` given as a second factor too, while the policy requires one.
    pub fn requiring_context(self, required_context: Option<String>) -> Self {
        Self {
            required_context,
            ..self
        }
    }
}

/// The routes a browser signs in through the identity provider by: there, and back.
pub fn provider_sign_in_router<I, P, R, S, X, Z, A>(
    api: ProviderSignInApi<I, P, R, S, X, Z, A>,
) -> Router
where
    I: IdentityProvider + 'static,
    P: ProviderPrincipals + 'static,
    R: ProviderSignIns + 'static,
    S: Sessions + 'static,
    X: SecondFactorPolicy + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
{
    Router::new()
        .route(
            provider_sign_in::PATH,
            get(provider_sign_in::depart::<I, P, R, S, X, Z, A>),
        )
        .route(
            provider_sign_in::CALLBACK,
            get(provider_sign_in::callback::<I, P, R, S, X, Z, A>),
        )
        .with_state(Arc::new(api))
}

/// What completing a pending session with a recovery code needs: where pending sessions,
/// sessions, attempts and recovery codes are kept, and where the use is decided and recorded.
pub struct RecoveryApi<Q, S, T, R, Z, A> {
    pending: Q,
    sessions: S,
    throttle: T,
    codes: R,
    authorisation: Z,
    audit: A,
}

impl<Q, S, T, R, Z, A> RecoveryApi<Q, S, T, R, Z, A> {
    pub fn new(pending: Q, sessions: S, throttle: T, codes: R, authorisation: Z, audit: A) -> Self {
        Self {
            pending,
            sessions,
            throttle,
            codes,
            authorisation,
            audit,
        }
    }
}

/// The recovery-code route of a pending session.
pub fn recovery_router<Q, S, T, R, Z, A>(api: RecoveryApi<Q, S, T, R, Z, A>) -> Router
where
    Q: PendingSessions + 'static,
    S: Sessions + 'static,
    T: SignInThrottle + 'static,
    R: RecoveryCodes + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
{
    Router::new()
        .route(
            recovery_code::PATH,
            post(recovery_code::complete::<Q, S, T, R, Z, A>),
        )
        .layer(DefaultBodyLimit::max(SIGN_IN_BODY_LIMIT))
        .with_state(Arc::new(api))
}

/// What resetting a principal's second factors needs: whose session asks, where principals are
/// found and their factors reset, who administers the install, and where the reset is recorded.
pub struct SecondFactorResetApi<S, P, X, Z, A> {
    sessions: S,
    lifetime: SessionLifetime,
    principals: P,
    resets: X,
    authorisation: Z,
    audit: A,
}

impl<S, P, X, Z, A> SecondFactorResetApi<S, P, X, Z, A> {
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        principals: P,
        resets: X,
        authorisation: Z,
        audit: A,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            principals,
            resets,
            authorisation,
            audit,
        }
    }
}

/// What ending and restoring a person's access needs: whose session asks, where access is kept,
/// what hashes the password a restored person is left with, who administers the install, and which
/// repositories are declared.
pub struct AccessApi<S, X, H, Z, A, D> {
    sessions: S,
    lifetime: SessionLifetime,
    access: X,
    passwords: H,
    authorisation: Z,
    audit: A,
    directory: D,
    /// Where people reach Vauban, under which a reset link leads.
    public_url: Option<String>,
}

impl<S, X, H, Z, A, D> AccessApi<S, X, H, Z, A, D> {
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        access: X,
        passwords: H,
        authorisation: Z,
        audit: A,
        directory: D,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            access,
            passwords,
            authorisation,
            audit,
            directory,
            public_url: None,
        }
    }

    /// The same routes, answering each reset link with the page that opens it under `public_url`.
    pub fn linking_at(self, public_url: &str) -> Self {
        Self {
            public_url: Some(public_url.trim_end_matches('/').to_owned()),
            ..self
        }
    }
}

/// The routes an administrator ends and restores a person's access by.
pub fn access_router<S, X, H, Z, A, D>(api: AccessApi<S, X, H, Z, A, D>) -> Router
where
    S: Sessions + 'static,
    X: PersonAccess + 'static,
    H: Passwords + 'static,
    Z: Authorisation + Reach + 'static,
    A: Audit + 'static,
    D: RepositoryDirectory + 'static,
{
    Router::new()
        .route(
            access::PATH,
            get(access::read::<S, X, H, Z, A, D>)
                .delete(access::end::<S, X, H, Z, A, D>)
                .put(access::restore::<S, X, H, Z, A, D>),
        )
        .with_state(Arc::new(api))
}

/// What listing the install's principals needs: where sessions are held and how long they live,
/// where principals are read from, and who administers the install.
pub struct PrincipalsApi<S, D, Z> {
    sessions: S,
    lifetime: SessionLifetime,
    directory: D,
    authorisation: Z,
}

impl<S, D, Z> PrincipalsApi<S, D, Z> {
    pub fn new(sessions: S, lifetime: SessionLifetime, directory: D, authorisation: Z) -> Self {
        Self {
            sessions,
            lifetime,
            directory,
            authorisation,
        }
    }
}

/// The route the install's principals are listed by.
pub fn principals_router<S, D, Z>(api: PrincipalsApi<S, D, Z>) -> Router
where
    S: Sessions + 'static,
    D: PrincipalDirectory + 'static,
    Z: Authorisation + 'static,
{
    Router::new()
        .route(principals::PATH, get(principals::list::<S, D, Z>))
        .with_state(Arc::new(api))
}

/// The route an administrator resets a principal's second factors by.
pub fn second_factor_reset_router<S, P, X, Z, A>(api: SecondFactorResetApi<S, P, X, Z, A>) -> Router
where
    S: Sessions + 'static,
    P: Principals + 'static,
    X: SecondFactorReset + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
{
    Router::new()
        .route(
            second_factor_reset::PATH,
            delete(second_factor_reset::reset::<S, P, X, Z, A>),
        )
        .with_state(Arc::new(api))
}

/// What enrolling a second factor in a pending session needs: where pending sessions, sessions,
/// attempts and factors are kept, the keyring that seals TOTP secrets, and where the enrolment is
/// decided and recorded.
pub struct EnrolmentApi<Q, S, T, F, K, Z, A, C = NoSecondFactors> {
    pending: Q,
    sessions: S,
    throttle: T,
    totp: F,
    keyring: TotpKeyring,
    passkeys: K,
    authorisation: Z,
    audit: A,
    ceremonies: C,
    relying_party: Option<PasskeyRelyingParty>,
}

impl<Q, S, T, F, K, Z, A> EnrolmentApi<Q, S, T, F, K, Z, A> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pending: Q,
        sessions: S,
        throttle: T,
        totp: F,
        keyring: TotpKeyring,
        passkeys: K,
        authorisation: Z,
        audit: A,
    ) -> Self {
        Self {
            pending,
            sessions,
            throttle,
            totp,
            keyring,
            passkeys,
            authorisation,
            audit,
            ceremonies: NoSecondFactors,
            relying_party: None,
        }
    }

    /// Enrols passkeys too, their ceremonies kept in `ceremonies`, for the relying party the
    /// install's public URL names; without one, passkeys are unavailable.
    pub fn enrolling_passkeys<C>(
        self,
        ceremonies: C,
        relying_party: Option<PasskeyRelyingParty>,
    ) -> EnrolmentApi<Q, S, T, F, K, Z, A, C> {
        EnrolmentApi {
            pending: self.pending,
            sessions: self.sessions,
            throttle: self.throttle,
            totp: self.totp,
            keyring: self.keyring,
            passkeys: self.passkeys,
            authorisation: self.authorisation,
            audit: self.audit,
            ceremonies,
            relying_party,
        }
    }
}

/// The routes a session pending the enrolment of a second factor completes by.
pub fn enrolment_router<Q, S, T, F, K, Z, A, C>(api: EnrolmentApi<Q, S, T, F, K, Z, A, C>) -> Router
where
    Q: PendingSessions + 'static,
    S: Sessions + 'static,
    T: SignInThrottle + 'static,
    F: TotpFactors + 'static,
    K: Passkeys + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
    C: PasskeyCeremonies + 'static,
{
    Router::new()
        .route(
            session::ENROL_TOTP,
            post(enrolment::begin_totp::<Q, S, T, F, K, Z, A, C>),
        )
        .route(
            enrolment::TOTP_CONFIRMATION,
            post(enrolment::confirm_totp::<Q, S, T, F, K, Z, A, C>),
        )
        .route(
            session::ENROL_PASSKEY,
            post(enrolment::begin_passkey::<Q, S, T, F, K, Z, A, C>),
        )
        .route(
            enrolment::PASSKEY_REGISTRATION,
            post(enrolment::finish_passkey::<Q, S, T, F, K, Z, A, C>),
        )
        .layer(DefaultBodyLimit::max(PASSKEY_BODY_LIMIT))
        .with_state(Arc::new(api))
}

/// What the second-factor policy needs: whose session asks, where the policy is kept, who
/// administers the install, and where a change is recorded.
pub struct SecondFactorPolicyApi<S, X, Z, A> {
    sessions: S,
    lifetime: SessionLifetime,
    policy: X,
    authorisation: Z,
    audit: A,
}

impl<S, X, Z, A> SecondFactorPolicyApi<S, X, Z, A> {
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        policy: X,
        authorisation: Z,
        audit: A,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            policy,
            authorisation,
            audit,
        }
    }
}

/// What proving a session afresh needs: whose session asks, where principals, passwords, TOTP
/// factors and attempts are kept, the keyring that opens the factors, where the proof is decided
/// and recorded, and which proxies name the client.
pub struct SessionProofApi<S, U, W, F, T, Z, A> {
    sessions: S,
    lifetime: SessionLifetime,
    principals: U,
    passwords: W,
    totp: F,
    keyring: TotpKeyring,
    throttle: T,
    authorisation: Z,
    audit: A,
    proxies: TrustedProxies,
}

impl<S, U, W, F, T, Z, A> SessionProofApi<S, U, W, F, T, Z, A> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        principals: U,
        passwords: W,
        totp: F,
        keyring: TotpKeyring,
        throttle: T,
        authorisation: Z,
        audit: A,
        proxies: TrustedProxies,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            principals,
            passwords,
            totp,
            keyring,
            throttle,
            authorisation,
            audit,
            proxies,
        }
    }
}

/// The route a signed-in principal proves its session afresh by.
pub fn session_proof_router<S, U, W, F, T, Z, A>(
    api: SessionProofApi<S, U, W, F, T, Z, A>,
) -> Router
where
    S: Sessions + 'static,
    U: Principals + 'static,
    W: Passwords + 'static,
    F: TotpFactors + 'static,
    T: SignInThrottle + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
{
    Router::new()
        .route(
            second_factors::SESSION_PROOF,
            post(session_proof::prove::<S, U, W, F, T, Z, A>),
        )
        .layer(DefaultBodyLimit::max(SIGN_IN_BODY_LIMIT))
        .with_state(Arc::new(api))
}

/// The route an administrator reads and changes the second-factor policy by.
pub fn second_factor_policy_router<S, X, Z, A>(api: SecondFactorPolicyApi<S, X, Z, A>) -> Router
where
    S: Sessions + 'static,
    X: SecondFactorPolicySwitch + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
{
    Router::new()
        .route(
            second_factor_policy::PATH,
            get(second_factor_policy::read::<S, X, Z, A>)
                .put(second_factor_policy::change::<S, X, Z, A>),
        )
        .with_state(Arc::new(api))
}

/// What completing a pending session with a passkey needs: where pending sessions, sessions,
/// attempts, passkeys and their ceremonies are kept, the relying party the install's public URL
/// names, and where the use is decided and recorded.
pub struct PasskeySignInApi<Q, S, T, P, C, Z, A> {
    pending: Q,
    sessions: S,
    throttle: T,
    passkeys: P,
    ceremonies: C,
    relying_party: Option<PasskeyRelyingParty>,
    authorisation: Z,
    audit: A,
}

impl<Q, S, T, P, C, Z, A> PasskeySignInApi<Q, S, T, P, C, Z, A> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pending: Q,
        sessions: S,
        throttle: T,
        passkeys: P,
        ceremonies: C,
        relying_party: Option<PasskeyRelyingParty>,
        authorisation: Z,
        audit: A,
    ) -> Self {
        Self {
            pending,
            sessions,
            throttle,
            passkeys,
            ceremonies,
            relying_party,
            authorisation,
            audit,
        }
    }
}

/// The passkey routes of a pending session.
pub fn passkey_sign_in_router<Q, S, T, P, C, Z, A>(
    api: PasskeySignInApi<Q, S, T, P, C, Z, A>,
) -> Router
where
    Q: PendingSessions + 'static,
    S: Sessions + 'static,
    T: SignInThrottle + 'static,
    P: Passkeys + 'static,
    C: PasskeyCeremonies + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
{
    Router::new()
        .route(
            passkey_sign_in::CHALLENGE,
            post(passkey_sign_in::challenge::<Q, S, T, P, C, Z, A>),
        )
        .route(
            passkey_sign_in::ANSWER,
            post(passkey_sign_in::answer::<Q, S, T, P, C, Z, A>),
        )
        .layer(DefaultBodyLimit::max(PASSKEY_BODY_LIMIT))
        .with_state(Arc::new(api))
}

/// Bytes of request body a passkey route reads: an answer, its signature and its data.
const PASSKEY_BODY_LIMIT: usize = 16 * 1024;

/// What `/v2/token` needs: where tokens and attempts are kept, the signing keys, and which
/// proxies name the client.
pub struct RegistryTokenApi<K, T> {
    tokens: K,
    throttle: T,
    keys: SigningKeys,
    proxies: TrustedProxies,
}

impl<K, T> RegistryTokenApi<K, T> {
    pub fn new(tokens: K, throttle: T, keys: SigningKeys, proxies: TrustedProxies) -> Self {
        Self {
            tokens,
            throttle,
            keys,
            proxies,
        }
    }
}

/// `/v2/token`. The server must be run with `ConnectInfo<SocketAddr>`, which exchange throttles
/// by. It takes no cookie, so no same-origin check applies.
pub fn registry_token_router<K, T>(api: RegistryTokenApi<K, T>) -> Router
where
    K: Tokens + 'static,
    T: SignInThrottle + 'static,
{
    Router::new()
        .route(registry_token::PATH, get(registry_token::issue::<K, T>))
        .with_state(Arc::new(api))
}

/// What the token routes need: whose session asks, where principals and tokens are kept, who
/// administers the install, where events are recorded, and which repositories a scope may name.
pub struct TokensApi<S, P, K, Z, A, D> {
    sessions: S,
    lifetime: SessionLifetime,
    principals: P,
    tokens: K,
    authorisation: Z,
    audit: A,
    directory: D,
    registry: Option<RegistryHost>,
}

impl<S, P, K, Z, A, D> TokensApi<S, P, K, Z, A, D> {
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        principals: P,
        tokens: K,
        authorisation: Z,
        audit: A,
        directory: D,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            principals,
            tokens,
            authorisation,
            audit,
            directory,
            registry: None,
        }
    }

    /// Names where registry clients log in, alongside the tokens they log in with.
    pub fn serving_registry(self, registry: Option<RegistryHost>) -> Self {
        Self { registry, ..self }
    }
}

/// The token and service account routes, for a signed-in principal.
pub fn tokens_router<S, P, K, Z, A, D>(api: TokensApi<S, P, K, Z, A, D>) -> Router
where
    S: Sessions + 'static,
    P: Principals + 'static,
    K: Tokens + 'static,
    Z: Authorisation + Reach + 'static,
    A: Audit + 'static,
    D: RepositoryDirectory + 'static,
{
    Router::new()
        .route(
            tokens::TOKENS,
            get(tokens::list::<S, P, K, Z, A, D>).post(tokens::mint::<S, P, K, Z, A, D>),
        )
        .route(tokens::TOKEN, delete(tokens::revoke::<S, P, K, Z, A, D>))
        .route(
            tokens::TOKEN_REACH,
            post(tokens::preview_reach::<S, P, K, Z, A, D>),
        )
        .route(
            tokens::SERVICE_ACCOUNTS,
            get(tokens::list_service_accounts::<S, P, K, Z, A, D>)
                .post(tokens::create_service_account::<S, P, K, Z, A, D>),
        )
        .route(
            tokens::SERVICE_TOKENS,
            get(tokens::list_service_tokens::<S, P, K, Z, A, D>)
                .post(tokens::mint_service_token::<S, P, K, Z, A, D>),
        )
        .route(
            tokens::SERVICE_TOKEN,
            delete(tokens::revoke_service_token::<S, P, K, Z, A, D>),
        )
        .layer(DefaultBodyLimit::max(TOKEN_BODY_LIMIT))
        .with_state(Arc::new(api))
}

/// Bytes of request body a token route reads: a name, an expiry and a scope.
const TOKEN_BODY_LIMIT: usize = 64 * 1024;

/// What the invitation routes need: whose session asks, where invitations, sessions and
/// attempts are kept, who administers the install, where events are recorded, and which proxies
/// name the client.
pub struct InvitationsApi<
    S,
    I,
    H,
    T,
    Z,
    A,
    B = NoBreachCheck,
    Q = NoSecondFactors,
    X = NoSecondFactors,
> {
    sessions: S,
    lifetime: SessionLifetime,
    invitations: I,
    passwords: H,
    throttle: T,
    authorisation: Z,
    audit: A,
    proxies: TrustedProxies,
    breaches: B,
    pending: Q,
    policy: X,
    /// Where people reach Vauban, under which an invitation's link leads.
    public_url: Option<String>,
}

impl<S, I, H, T, Z, A> InvitationsApi<S, I, H, T, Z, A> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        invitations: I,
        passwords: H,
        throttle: T,
        authorisation: Z,
        audit: A,
        proxies: TrustedProxies,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            invitations,
            passwords,
            throttle,
            authorisation,
            audit,
            proxies,
            breaches: NoBreachCheck,
            pending: NoSecondFactors,
            policy: NoSecondFactors,
            public_url: None,
        }
    }

    /// Asks `breaches` about every password chosen on accepting.
    pub fn checking_breaches<B>(self, breaches: B) -> InvitationsApi<S, I, H, T, Z, A, B> {
        InvitationsApi {
            sessions: self.sessions,
            lifetime: self.lifetime,
            invitations: self.invitations,
            passwords: self.passwords,
            throttle: self.throttle,
            authorisation: self.authorisation,
            audit: self.audit,
            proxies: self.proxies,
            breaches,
            pending: self.pending,
            policy: self.policy,
            public_url: self.public_url,
        }
    }
}

impl<S, I, H, T, Z, A, B> InvitationsApi<S, I, H, T, Z, A, B> {
    /// Leaves the session an acceptance opens pending the enrolment of a second factor, kept in
    /// `pending`, while `policy` requires one of every principal.
    pub fn following_second_factor_policy<Q, X>(
        self,
        pending: Q,
        policy: X,
    ) -> InvitationsApi<S, I, H, T, Z, A, B, Q, X> {
        InvitationsApi {
            sessions: self.sessions,
            lifetime: self.lifetime,
            invitations: self.invitations,
            passwords: self.passwords,
            throttle: self.throttle,
            authorisation: self.authorisation,
            audit: self.audit,
            proxies: self.proxies,
            breaches: self.breaches,
            pending,
            policy,
            public_url: self.public_url,
        }
    }
}

impl<S, I, H, T, Z, A, B, Q, X> InvitationsApi<S, I, H, T, Z, A, B, Q, X> {
    /// The same routes, answering each invitation with the link that opens it under `public_url`.
    pub fn linking_at(self, public_url: &str) -> Self {
        Self {
            public_url: Some(public_url.trim_end_matches('/').to_owned()),
            ..self
        }
    }
}

/// The invitation routes. The server must be run with `ConnectInfo<SocketAddr>`, which
/// acceptance throttles by.
pub fn invitations_router<S, I, H, T, Z, A, B, Q, X>(
    api: InvitationsApi<S, I, H, T, Z, A, B, Q, X>,
) -> Router
where
    S: Sessions + 'static,
    I: Invitations + 'static,
    H: Passwords + 'static,
    T: SignInThrottle + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
    B: BreachedPasswords + 'static,
    Q: PendingSessions + 'static,
    X: SecondFactorPolicy + 'static,
{
    Router::new()
        .route(
            invitations::INVITATIONS,
            get(invitations::list::<S, I, H, T, Z, A, B, Q, X>)
                .post(invitations::invite::<S, I, H, T, Z, A, B, Q, X>),
        )
        .route(
            invitations::INVITATION,
            delete(invitations::withdraw::<S, I, H, T, Z, A, B, Q, X>),
        )
        .route(
            invitations::ACCEPTANCES,
            post(invitations::accept::<S, I, H, T, Z, A, B, Q, X>),
        )
        .layer(DefaultBodyLimit::max(SIGN_IN_BODY_LIMIT))
        .with_state(Arc::new(api))
}

/// What the reset routes need: whose session asks, where reset links and attempts are kept, who
/// administers the install, where events are recorded, and which proxies name the client.
pub struct PasswordResetsApi<S, R, H, T, Z, A, B = NoBreachCheck> {
    sessions: S,
    lifetime: SessionLifetime,
    resets: R,
    passwords: H,
    throttle: T,
    authorisation: Z,
    audit: A,
    proxies: TrustedProxies,
    breaches: B,
    /// Where people reach Vauban, under which a reset link leads.
    public_url: Option<String>,
}

impl<S, R, H, T, Z, A> PasswordResetsApi<S, R, H, T, Z, A> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        resets: R,
        passwords: H,
        throttle: T,
        authorisation: Z,
        audit: A,
        proxies: TrustedProxies,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            resets,
            passwords,
            throttle,
            authorisation,
            audit,
            proxies,
            breaches: NoBreachCheck,
            public_url: None,
        }
    }

    /// Asks `breaches` about every password chosen through a reset link.
    pub fn checking_breaches<B>(self, breaches: B) -> PasswordResetsApi<S, R, H, T, Z, A, B> {
        PasswordResetsApi {
            sessions: self.sessions,
            lifetime: self.lifetime,
            resets: self.resets,
            passwords: self.passwords,
            throttle: self.throttle,
            authorisation: self.authorisation,
            audit: self.audit,
            proxies: self.proxies,
            breaches,
            public_url: self.public_url,
        }
    }
}

impl<S, R, H, T, Z, A, B> PasswordResetsApi<S, R, H, T, Z, A, B> {
    /// The same routes, answering each reset link with the page that opens it under `public_url`.
    pub fn linking_at(self, public_url: &str) -> Self {
        Self {
            public_url: Some(public_url.trim_end_matches('/').to_owned()),
            ..self
        }
    }
}

/// The reset routes. The server must be run with `ConnectInfo<SocketAddr>`, which using a link
/// throttles by.
pub fn password_resets_router<S, R, H, T, Z, A, B>(
    api: PasswordResetsApi<S, R, H, T, Z, A, B>,
) -> Router
where
    S: Sessions + 'static,
    R: PasswordResets + 'static,
    H: Passwords + 'static,
    T: SignInThrottle + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
    B: BreachedPasswords + 'static,
{
    Router::new()
        .route(
            password_resets::PASSWORD_RESETS,
            get(password_resets::list::<S, R, H, T, Z, A, B>)
                .post(password_resets::issue::<S, R, H, T, Z, A, B>),
        )
        .route(
            password_resets::PASSWORD_RESET,
            delete(password_resets::withdraw::<S, R, H, T, Z, A, B>),
        )
        .route(
            password_resets::PASSWORD_RESET_LOOKUPS,
            post(password_resets::look_up::<S, R, H, T, Z, A, B>),
        )
        .route(
            password_resets::PASSWORD_RESET_USES,
            post(password_resets::reset::<S, R, H, T, Z, A, B>),
        )
        .layer(DefaultBodyLimit::max(SIGN_IN_BODY_LIMIT))
        .with_state(Arc::new(api))
}

/// What the sign-up routes need: whose session asks, where sign-ups and attempts are kept, who
/// administers the install, where events are recorded, which proxies name the client, and which
/// repositories are declared.
pub struct SignUpApi<S, U, H, T, Z, A, D, B = NoBreachCheck> {
    sessions: S,
    lifetime: SessionLifetime,
    sign_ups: U,
    passwords: H,
    throttle: T,
    authorisation: Z,
    audit: A,
    proxies: TrustedProxies,
    directory: D,
    breaches: B,
}

impl<S, U, H, T, Z, A, D> SignUpApi<S, U, H, T, Z, A, D> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        sign_ups: U,
        passwords: H,
        throttle: T,
        authorisation: Z,
        audit: A,
        proxies: TrustedProxies,
        directory: D,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            sign_ups,
            passwords,
            throttle,
            authorisation,
            audit,
            proxies,
            directory,
            breaches: NoBreachCheck,
        }
    }

    /// Asks `breaches` about every password chosen on requesting.
    pub fn checking_breaches<B>(self, breaches: B) -> SignUpApi<S, U, H, T, Z, A, D, B> {
        SignUpApi {
            sessions: self.sessions,
            lifetime: self.lifetime,
            sign_ups: self.sign_ups,
            passwords: self.passwords,
            throttle: self.throttle,
            authorisation: self.authorisation,
            audit: self.audit,
            proxies: self.proxies,
            directory: self.directory,
            breaches,
        }
    }
}

/// The sign-up routes. The server must be run with `ConnectInfo<SocketAddr>`, which a request
/// is bounded by.
pub fn sign_up_router<S, U, H, T, Z, A, D, B>(api: SignUpApi<S, U, H, T, Z, A, D, B>) -> Router
where
    S: Sessions + 'static,
    U: SignUps + 'static,
    H: Passwords + 'static,
    T: SignInThrottle + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
    D: RepositoryDirectory + 'static,
    B: BreachedPasswords + 'static,
{
    Router::new()
        .route(
            sign_up::SWITCH,
            put(sign_up::switch::<S, U, H, T, Z, A, D, B>),
        )
        .route(
            sign_up::REQUESTS,
            get(sign_up::list::<S, U, H, T, Z, A, D, B>)
                .post(sign_up::request::<S, U, H, T, Z, A, D, B>),
        )
        .route(
            sign_up::REQUEST,
            delete(sign_up::decline::<S, U, H, T, Z, A, D, B>),
        )
        .route(
            sign_up::APPROVAL,
            post(sign_up::approve::<S, U, H, T, Z, A, D, B>),
        )
        .layer(DefaultBodyLimit::max(SIGN_IN_BODY_LIMIT))
        .with_state(Arc::new(api))
}

/// What the second-factor routes need: whose session asks, where factors and their keys are
/// kept, who decides a principal may write its own, and where that is recorded.
pub struct SecondFactorsApi<
    S,
    F,
    Z,
    A,
    R,
    T,
    P = NoSecondFactors,
    C = NoSecondFactors,
    X = NoSecondFactors,
> {
    sessions: S,
    lifetime: SessionLifetime,
    totp: F,
    keyring: TotpKeyring,
    recovery: R,
    throttle: T,
    authorisation: Z,
    audit: A,
    passkeys: P,
    ceremonies: C,
    relying_party: Option<PasskeyRelyingParty>,
    policy: X,
}

impl<S, F, Z, A, R, T> SecondFactorsApi<S, F, Z, A, R, T> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        totp: F,
        keyring: TotpKeyring,
        recovery: R,
        throttle: T,
        authorisation: Z,
        audit: A,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            totp,
            keyring,
            recovery,
            throttle,
            authorisation,
            audit,
            passkeys: NoSecondFactors,
            ceremonies: NoSecondFactors,
            relying_party: None,
            policy: NoSecondFactors,
        }
    }

    /// Enrols passkeys kept in `passkeys`, their ceremonies kept in `ceremonies`, for the relying
    /// party the install's public URL names, if it has one.
    pub fn enrolling_passkeys<P, C>(
        self,
        passkeys: P,
        ceremonies: C,
        relying_party: Option<PasskeyRelyingParty>,
    ) -> SecondFactorsApi<S, F, Z, A, R, T, P, C> {
        SecondFactorsApi {
            sessions: self.sessions,
            lifetime: self.lifetime,
            totp: self.totp,
            keyring: self.keyring,
            recovery: self.recovery,
            throttle: self.throttle,
            authorisation: self.authorisation,
            audit: self.audit,
            passkeys,
            ceremonies,
            relying_party,
            policy: self.policy,
        }
    }
}

impl<S, F, Z, A, R, T, P, C> SecondFactorsApi<S, F, Z, A, R, T, P, C> {
    /// Refuses removing a principal's last factor while `policy` requires one.
    pub fn following_second_factor_policy<X>(
        self,
        policy: X,
    ) -> SecondFactorsApi<S, F, Z, A, R, T, P, C, X> {
        SecondFactorsApi {
            sessions: self.sessions,
            lifetime: self.lifetime,
            totp: self.totp,
            keyring: self.keyring,
            recovery: self.recovery,
            throttle: self.throttle,
            authorisation: self.authorisation,
            audit: self.audit,
            passkeys: self.passkeys,
            ceremonies: self.ceremonies,
            relying_party: self.relying_party,
            policy,
        }
    }
}

/// The signed-in principal's own second factors.
pub fn second_factors_router<S, F, Z, A, R, T, P, C, X>(
    api: SecondFactorsApi<S, F, Z, A, R, T, P, C, X>,
) -> Router
where
    S: Sessions + 'static,
    F: TotpFactors + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
    R: RecoveryCodes + 'static,
    T: SignInThrottle + 'static,
    P: Passkeys + 'static,
    C: PasskeyCeremonies + 'static,
    X: SecondFactorPolicy + 'static,
{
    Router::new()
        .route(
            second_factors::SECOND_FACTORS,
            get(second_factors::list::<S, F, Z, A, R, T, P, C, X>),
        )
        .route(
            second_factors::TOTP_FACTORS,
            post(second_factors::begin_totp::<S, F, Z, A, R, T, P, C, X>),
        )
        .route(
            second_factors::TOTP_FACTOR,
            delete(second_factors::remove_totp::<S, F, Z, A, R, T, P, C, X>),
        )
        .route(
            second_factors::TOTP_FACTOR_NAME,
            put(second_factors::rename_totp::<S, F, Z, A, R, T, P, C, X>),
        )
        .route(
            second_factors::RECOVERY_CODES,
            post(second_factors::issue_recovery_codes::<S, F, Z, A, R, T, P, C, X>),
        )
        .route(
            second_factors::PASSKEYS,
            post(second_factors::begin_passkey::<S, F, Z, A, R, T, P, C, X>),
        )
        .route(
            second_factors::PASSKEY,
            delete(second_factors::remove_passkey::<S, F, Z, A, R, T, P, C, X>),
        )
        .route(
            second_factors::PASSKEY_NAME,
            put(second_factors::rename_passkey::<S, F, Z, A, R, T, P, C, X>),
        )
        .route(
            second_factors::PASSKEY_PROOF_CHALLENGE,
            post(second_factors::challenge_passkey_proof::<S, F, Z, A, R, T, P, C, X>),
        )
        .route(
            second_factors::PASSKEY_PROOF,
            post(second_factors::prove_with_passkey::<S, F, Z, A, R, T, P, C, X>),
        )
        .route(
            second_factors::PASSKEY_REGISTRATION,
            post(second_factors::finish_passkey::<S, F, Z, A, R, T, P, C, X>),
        )
        .route(
            second_factors::TOTP_CONFIRMATION,
            post(second_factors::confirm_totp::<S, F, Z, A, R, T, P, C, X>),
        )
        .layer(DefaultBodyLimit::max(SIGN_IN_BODY_LIMIT))
        .with_state(Arc::new(api))
}

/// What the audit routes answer from: who is signed in, who administers the install, the record
/// read as its writer, and what its references are named now.
pub struct AuditApi<S, Z, R, N, D> {
    sessions: S,
    lifetime: SessionLifetime,
    authorisation: Z,
    records: R,
    names: N,
    directory: D,
}

impl<S, Z, R, N, D> AuditApi<S, Z, R, N, D> {
    pub fn new(
        sessions: S,
        lifetime: SessionLifetime,
        authorisation: Z,
        records: R,
        names: N,
        directory: D,
    ) -> Self {
        Self {
            sessions,
            lifetime,
            authorisation,
            records,
            names,
            directory,
        }
    }
}

pub fn audit_router<S, Z, R, N, D>(api: AuditApi<S, Z, R, N, D>) -> Router
where
    S: Sessions + 'static,
    Z: Authorisation + 'static,
    R: AuditRecords + 'static,
    N: AuditNames + 'static,
    D: RepositoryDirectory + 'static,
{
    Router::new()
        .route(audit::AUDIT, get(audit::read::<S, Z, R, N, D>))
        .route(audit::EXPORT, get(audit::export::<S, Z, R, N, D>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        session::sign_in,
        session::read,
        session::sign_out,
        session::verify_totp,
        provider_sign_in::depart,
        provider_sign_in::callback,
        enrolment::begin_totp,
        enrolment::confirm_totp,
        enrolment::begin_passkey,
        enrolment::finish_passkey,
        recovery_code::complete,
        passkey_sign_in::challenge,
        passkey_sign_in::answer,
        second_factors::list,
        second_factors::begin_totp,
        second_factors::confirm_totp,
        second_factors::remove_totp,
        second_factors::rename_totp,
        second_factors::issue_recovery_codes,
        second_factors::begin_passkey,
        second_factors::finish_passkey,
        second_factors::remove_passkey,
        second_factors::rename_passkey,
        second_factors::challenge_passkey_proof,
        second_factors::prove_with_passkey,
        session_proof::prove,
        principals::list,
        access::read,
        access::end,
        access::restore,
        second_factor_reset::reset,
        second_factor_policy::read,
        second_factor_policy::change,
        tokens::list,
        tokens::mint,
        tokens::preview_reach,
        tokens::revoke,
        tokens::list_service_accounts,
        tokens::create_service_account,
        tokens::list_service_tokens,
        tokens::mint_service_token,
        tokens::revoke_service_token,
        invitations::invite,
        invitations::list,
        invitations::withdraw,
        invitations::accept,
        password_resets::issue,
        password_resets::list,
        password_resets::withdraw,
        password_resets::look_up,
        password_resets::reset,
        sign_up::switch,
        sign_up::list,
        sign_up::approve,
        sign_up::decline,
        sign_up::request,
        audit::read,
        audit::export
    ),
    tags(
        (name = "session", description = "Signing in to the web interface, and out of it."),
        (name = "second-factors", description = "The second factors a principal signs in with after its password."),
        (name = "tokens", description = "What registry clients sign in with, and the service accounts that hold them."),
        (name = "invitations", description = "Joining by an administrator's invitation."),
        (name = "password-resets", description = "A forgotten password reset through a link an administrator issues."),
        (name = "principals", description = "The install's principals, for an administrator to act on."),
        (name = "sign-up", description = "Joining by a request an administrator approves."),
        (name = "audit", description = "The audit record, read and exported as it stands.")
    )
)]
struct SessionDocument;

/// The session routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    SessionDocument::openapi()
}
