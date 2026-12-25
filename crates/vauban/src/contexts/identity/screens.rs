//! Identity's screens: signing in and up, second factors, tokens, principals and the audit record.

use axum::Router;
use sqlx::PgPool;
use vauban_identity::application::{
    PersonAccess, Principals, appoint_install_administrator, bootstrap_principal,
    require_second_factors_from_install,
};
use vauban_identity::domain::{
    PasskeyRelyingParty, Password, PrincipalName, RegistryHost, SessionLifetime, TotpKeyring,
};
use vauban_identity::infrastructure::breached_passwords::PwnedPasswordsRange;
use vauban_identity::infrastructure::http as session;
use vauban_identity::infrastructure::http::NoSignUp;
use vauban_identity::infrastructure::http::{
    AccessApi, AuditApi, EnrolmentApi, InvitationsApi, PasskeySignInApi, PasswordResetsApi,
    PrincipalsApi, ProviderSignInApi, RecoveryApi, SecondFactorPolicyApi, SecondFactorResetApi,
    SecondFactorsApi, SessionApi, SessionProofApi, SignUpApi, TokensApi, TrustedProxies,
};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresAuditNames, PostgresGrants, PostgresInvitations, PostgresPasskeyCeremonies,
    PostgresPasskeys, PostgresPasswordResets, PostgresPendingSessions, PostgresPersonAccess,
    PostgresPrincipals, PostgresProviderPrincipals, PostgresProviderSignIns, PostgresRecoveryCodes,
    PostgresSecondFactorPolicy, PostgresSecondFactorReset, PostgresSessions,
    PostgresSignInThrottle, PostgresSignUps, PostgresTokens, PostgresTotpFactors,
};

use crate::contexts::Screens;
use crate::contexts::identity::IdentitySettings;

/// How this install signs people in, read from its settings once.
pub struct SignIn {
    settings: IdentitySettings,
    passwords: Argon2Passwords,
    keyring: TotpKeyring,
}

type SignInApi = SessionApi<
    PostgresPrincipals,
    PostgresSessions,
    Argon2Passwords,
    PostgresSignInThrottle,
    NoSignUp,
    PostgresPendingSessions,
    PostgresTotpFactors,
    PostgresPasskeys,
>;

impl SignIn {
    /// Reads the settings, once the operator's principal they name exists.
    pub async fn prepared(
        pool: &PgPool,
        settings: IdentitySettings,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let passwords = Argon2Passwords::new(cores);
        bootstrap(pool, &settings, &passwords).await?;
        let keyring = settings.totp.keyring()?;
        Ok(Self {
            settings,
            passwords,
            keyring,
        })
    }

    fn lifetime(&self) -> SessionLifetime {
        self.settings.lifetime.lifetime()
    }

    fn proxies(&self) -> TrustedProxies {
        self.settings.trusted_proxies.clone()
    }

    pub fn public_url(&self) -> Option<&str> {
        self.settings.public_url.as_deref()
    }

    fn corpus(&self) -> Option<PwnedPasswordsRange> {
        self.settings
            .breached_passwords_url
            .as_deref()
            .map(PwnedPasswordsRange::new)
    }

    fn api(&self, pool: &PgPool) -> SignInApi {
        SessionApi::new(
            PostgresPrincipals::new(pool.clone()),
            PostgresSessions::new(pool.clone()),
            self.passwords.clone(),
            PostgresSignInThrottle::new(pool.clone()),
            self.lifetime(),
            self.proxies(),
        )
        .challenging_second_factors(
            PostgresPendingSessions::new(pool.clone()),
            PostgresTotpFactors::new(pool.clone()),
            PostgresPasskeys::new(pool.clone()),
            self.keyring.clone(),
        )
    }
}

#[derive(Debug, thiserror::Error)]
#[error(
    "VAUBAN_BOOTSTRAP_PRINCIPAL names `{0}`, an account nobody holds: this person signs in first, \
     with the setting left out until then, or VAUBAN_BOOTSTRAP_PASSWORD creates the account"
)]
struct OperatorHeldByNobody(PrincipalName);

/// Creates the operator's principal unless it exists or no password is given, and has it
/// administer the install.
async fn bootstrap(
    pool: &PgPool,
    settings: &IdentitySettings,
    passwords: &Argon2Passwords,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(name) = &settings.bootstrap_principal else {
        return Ok(());
    };
    let principals = PostgresPrincipals::new(pool.clone());
    let name: PrincipalName = name.parse()?;
    let created = match settings.bootstrap_password.clone() {
        Some(password) => {
            bootstrap_principal(&principals, passwords, &name, &Password::new(password)).await?
        }
        None => false,
    };
    if PostgresPersonAccess::new(pool.clone())
        .has_ended(&name)
        .await?
    {
        println!(
            "vauban serve: the operator's principal `{name}` has had its access ended, left so"
        );
        return Ok(());
    }
    if principals.named(&name).await?.is_none() {
        return Err(OperatorHeldByNobody(name).into());
    }
    let outcome = if created {
        "created"
    } else {
        "exists, left as it is"
    };
    println!("vauban serve: the operator's principal `{name}` {outcome}");
    appoint_install_administrator(&principals, &PostgresGrants::new(pool.clone()), &name).await?;
    Ok(())
}

/// Signing in alone, all an install that keeps no audit record offers.
pub fn unaudited(pool: &PgPool, sign_in: &SignIn) -> Router {
    session::router(sign_in.api(pool))
}

pub async fn screens(
    screens: &Screens,
    sign_in: &SignIn,
) -> Result<Router, Box<dyn std::error::Error>> {
    if sign_in.settings.second_factors_required {
        require_second_factors_from_install(
            &PostgresSecondFactorPolicy::new(screens.pool.clone()),
            &screens.authorisation(),
            &screens.audit,
        )
        .await?;
    }
    let tokens = tokens(screens, sign_in)?;
    Ok(signing_in(screens, sign_in)?
        .merge(tokens)
        .merge(second_factors(screens, sign_in)?)
        .merge(joining(screens, sign_in))
        .merge(administration(screens, sign_in)))
}

/// Signing in, by password or through the identity provider.
fn signing_in(screens: &Screens, sign_in: &SignIn) -> Result<Router, Box<dyn std::error::Error>> {
    let pool = &screens.pool;
    let session_proof = SessionProofApi::new(
        PostgresSessions::new(pool.clone()),
        screens.lifetime,
        PostgresPrincipals::new(pool.clone()),
        sign_in.passwords.clone(),
        PostgresTotpFactors::new(pool.clone()),
        sign_in.keyring.clone(),
        PostgresSignInThrottle::new(pool.clone()),
        screens.authorisation(),
        screens.audit.clone(),
        sign_in.proxies(),
    );
    let through_provider = sign_in
        .settings
        .provider
        .provider(sign_in.public_url())?
        .map(|provider| {
            ProviderSignInApi::new(
                provider,
                PostgresProviderPrincipals::new(pool.clone()),
                PostgresProviderSignIns::new(pool.clone()),
                PostgresSessions::new(pool.clone()),
                PostgresSecondFactorPolicy::new(pool.clone()),
                screens.authorisation(),
                screens.audit.clone(),
            )
            .requiring_context(sign_in.settings.provider.oidc_required_acr.clone())
        });
    let api = sign_in
        .api(pool)
        .following_second_factor_policy(PostgresSecondFactorPolicy::new(pool.clone()));
    let api = match through_provider {
        Some(_) => api.offering_provider_sign_in(),
        None => api,
    };
    let routes = session::router(api.offering_sign_up(PostgresSignUps::new(pool.clone())))
        .merge(session::session_proof_router(session_proof));
    Ok(match through_provider {
        Some(provider) => routes.merge(session::provider_sign_in_router(provider)),
        None => routes,
    })
}

fn tokens(screens: &Screens, sign_in: &SignIn) -> Result<Router, Box<dyn std::error::Error>> {
    let pool = &screens.pool;
    Ok(session::tokens_router(
        TokensApi::new(
            PostgresSessions::new(pool.clone()),
            screens.lifetime,
            PostgresPrincipals::new(pool.clone()),
            PostgresTokens::new(pool.clone()),
            screens.authorisation(),
            screens.audit.clone(),
            screens.directory(),
        )
        .serving_registry(registry_host(sign_in.public_url())?),
    ))
}

/// The host clients name in an image's reference: the public URL's.
pub fn registry_host(
    public_url: Option<&str>,
) -> Result<Option<RegistryHost>, Box<dyn std::error::Error>> {
    Ok(public_url.map(str::parse::<RegistryHost>).transpose()?)
}

/// Enrolling second factors, signing in with them, and recovering without them.
fn second_factors(
    screens: &Screens,
    sign_in: &SignIn,
) -> Result<Router, Box<dyn std::error::Error>> {
    let pool = &screens.pool;
    let relying_party = || {
        sign_in
            .public_url()
            .map(str::parse::<PasskeyRelyingParty>)
            .transpose()
    };
    let enrolment = EnrolmentApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresTotpFactors::new(pool.clone()),
        sign_in.keyring.clone(),
        PostgresPasskeys::new(pool.clone()),
        screens.authorisation(),
        screens.audit.clone(),
    )
    .enrolling_passkeys(
        PostgresPasskeyCeremonies::new(pool.clone()),
        relying_party()?,
    );
    let enrolled = SecondFactorsApi::new(
        PostgresSessions::new(pool.clone()),
        screens.lifetime,
        PostgresTotpFactors::new(pool.clone()),
        sign_in.keyring.clone(),
        PostgresRecoveryCodes::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        screens.authorisation(),
        screens.audit.clone(),
    )
    .enrolling_passkeys(
        PostgresPasskeys::new(pool.clone()),
        PostgresPasskeyCeremonies::new(pool.clone()),
        relying_party()?,
    )
    .following_second_factor_policy(PostgresSecondFactorPolicy::new(pool.clone()));
    let passkey_sign_in = PasskeySignInApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresPasskeys::new(pool.clone()),
        PostgresPasskeyCeremonies::new(pool.clone()),
        relying_party()?,
        screens.authorisation(),
        screens.audit.clone(),
    );
    let recovery = RecoveryApi::new(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        PostgresSignInThrottle::new(pool.clone()),
        PostgresRecoveryCodes::new(pool.clone()),
        screens.authorisation(),
        screens.audit.clone(),
    );
    Ok(session::second_factors_router(enrolled)
        .merge(session::enrolment_router(enrolment))
        .merge(session::recovery_router(recovery))
        .merge(session::passkey_sign_in_router(passkey_sign_in)))
}

/// Invitations, sign-up and password resets: whatever sets a first or a new password.
fn joining(screens: &Screens, sign_in: &SignIn) -> Router {
    let pool = &screens.pool;
    let invitations = InvitationsApi::new(
        PostgresSessions::new(pool.clone()),
        screens.lifetime,
        PostgresInvitations::new(pool.clone()),
        sign_in.passwords.clone(),
        PostgresSignInThrottle::new(pool.clone()),
        screens.authorisation(),
        screens.audit.clone(),
        sign_in.proxies(),
    )
    .checking_breaches(sign_in.corpus())
    .following_second_factor_policy(
        PostgresPendingSessions::new(pool.clone()),
        PostgresSecondFactorPolicy::new(pool.clone()),
    );
    let invitations = match sign_in.public_url() {
        Some(public_url) => invitations.linking_at(public_url),
        None => invitations,
    };
    let password_resets = PasswordResetsApi::new(
        PostgresSessions::new(pool.clone()),
        screens.lifetime,
        PostgresPasswordResets::new(pool.clone()),
        sign_in.passwords.clone(),
        PostgresSignInThrottle::new(pool.clone()),
        screens.authorisation(),
        screens.audit.clone(),
        sign_in.proxies(),
    )
    .checking_breaches(sign_in.corpus());
    let password_resets = match sign_in.public_url() {
        Some(public_url) => password_resets.linking_at(public_url),
        None => password_resets,
    };
    let sign_up = SignUpApi::new(
        PostgresSessions::new(pool.clone()),
        screens.lifetime,
        PostgresSignUps::new(pool.clone()),
        sign_in.passwords.clone(),
        PostgresSignInThrottle::new(pool.clone()),
        screens.authorisation(),
        screens.audit.clone(),
        sign_in.proxies(),
        screens.directory(),
    )
    .checking_breaches(sign_in.corpus());
    session::invitations_router(invitations)
        .merge(session::password_resets_router(password_resets))
        .merge(session::sign_up_router(sign_up))
}

/// Who may sign in, by what factors, and what they did.
fn administration(screens: &Screens, sign_in: &SignIn) -> Router {
    let pool = &screens.pool;
    let access = AccessApi::new(
        PostgresSessions::new(pool.clone()),
        screens.lifetime,
        PostgresPersonAccess::new(pool.clone()),
        sign_in.passwords.clone(),
        screens.authorisation(),
        screens.audit.clone(),
        screens.directory(),
    );
    let access = match sign_in.public_url() {
        Some(public_url) => access.linking_at(public_url),
        None => access,
    };
    session::principals_router(PrincipalsApi::new(
        PostgresSessions::new(pool.clone()),
        screens.lifetime,
        PostgresPrincipals::new(pool.clone()),
        screens.authorisation(),
    ))
    .merge(session::access_router(access))
    .merge(session::second_factor_reset_router(
        SecondFactorResetApi::new(
            PostgresSessions::new(pool.clone()),
            screens.lifetime,
            PostgresPrincipals::new(pool.clone()),
            PostgresSecondFactorReset::new(pool.clone()),
            screens.authorisation(),
            screens.audit.clone(),
        ),
    ))
    .merge(session::second_factor_policy_router(
        SecondFactorPolicyApi::new(
            PostgresSessions::new(pool.clone()),
            screens.lifetime,
            PostgresSecondFactorPolicy::new(pool.clone()),
            screens.authorisation(),
            screens.audit.clone(),
        ),
    ))
    .merge(session::audit_router(AuditApi::new(
        PostgresSessions::new(pool.clone()),
        screens.lifetime,
        screens.authorisation(),
        screens.audit_records.clone(),
        PostgresAuditNames::new(pool.clone()),
        screens.directory(),
    )))
}
