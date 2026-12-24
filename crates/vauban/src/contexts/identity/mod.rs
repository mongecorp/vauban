//! Identity: how people and tokens sign in, and where what they do is audited.

use std::time::Duration;

use sqlx::PgPool;
use vauban_identity::domain::{SessionLifetime, TotpKeyring};
use vauban_identity::infrastructure::decision_cache::DEFAULT_LIFETIME;
use vauban_identity::infrastructure::http::{PROVIDER_SIGN_IN_CALLBACK, TrustedProxies};
use vauban_identity::infrastructure::openid_provider::OpenIdProvider;
use vauban_identity::infrastructure::postgres::PostgresTokens;
use vauban_identity::infrastructure::registry_token::{
    InvalidSigningKeys, SigningKeys, TokenIdentity,
};
use vauban_identity_contract::{Caller, Identity, IdentityError};

pub mod screens;
pub mod upkeep;

/// The web session at `/api/session`, served when `DATABASE_URL` is set.
#[derive(clap::Args)]
pub struct IdentitySettings {
    /// The operator's principal, created at startup unless it exists; never overwritten.
    #[arg(
        long,
        env = "VAUBAN_BOOTSTRAP_PRINCIPAL",
        requires = "bootstrap_password"
    )]
    pub bootstrap_principal: Option<String>,
    #[arg(
        long,
        env = "VAUBAN_BOOTSTRAP_PASSWORD",
        hide_env_values = true,
        requires = "bootstrap_principal"
    )]
    pub bootstrap_password: Option<String>,
    #[command(flatten)]
    pub lifetime: LifetimeSettings,
    #[command(flatten)]
    pub totp: TotpSettings,
    /// The URL people reach Vauban at, such as `https://vauban.example`: its host is the
    /// passkeys' relying party, and its origin the only one they may answer from; unset, no
    /// passkey can be enrolled.
    #[arg(long, env = "VAUBAN_PUBLIC_URL")]
    pub public_url: Option<String>,
    /// The proxies in front of serve whose `X-Forwarded-For` names the client, as addresses or
    /// CIDR blocks, comma-separated; unset, the peer is the client.
    #[arg(long, env = "VAUBAN_TRUSTED_PROXIES", default_value = "")]
    pub trusted_proxies: TrustedProxies,
    /// A Pwned Passwords range endpoint, such as `https://api.pwnedpasswords.com`, every
    /// password a person chooses is checked against by the first five characters of its SHA-1;
    /// unset, none leaves the install.
    #[arg(long, env = "VAUBAN_BREACHED_PASSWORDS_URL")]
    pub breached_passwords_url: Option<String>,
    /// Requires a second factor of every local principal from install time: set once, while no
    /// administrator has decided the policy, which stands from then on.
    #[arg(long, env = "VAUBAN_SECOND_FACTORS_REQUIRED")]
    pub second_factors_required: bool,
    #[command(flatten)]
    pub provider: ProviderSettings,
}

/// The external identity provider people may also sign in through; the browser
/// returns to `VAUBAN_PUBLIC_URL`, which it requires.
#[derive(clap::Args)]
pub struct ProviderSettings {
    /// The provider's issuer URL, such as `https://id.example/realms/acme`; unset, none is offered.
    #[arg(
        long,
        env = "VAUBAN_OIDC_ISSUER",
        requires_all = ["oidc_client_id", "oidc_client_secret", "public_url"]
    )]
    oidc_issuer: Option<String>,
    /// The client the provider knows Vauban as.
    #[arg(long, env = "VAUBAN_OIDC_CLIENT_ID")]
    oidc_client_id: Option<String>,
    #[arg(long, env = "VAUBAN_OIDC_CLIENT_SECRET", hide_env_values = true)]
    oidc_client_secret: Option<String>,
    /// The ID-token claim a principal's name comes from, lowercased.
    #[arg(
        long,
        env = "VAUBAN_OIDC_NAME_CLAIM",
        default_value = "preferred_username"
    )]
    oidc_name_claim: String,
    /// An `acr` that asserts a second factor as `amr` does, while the install requires one.
    #[arg(long, env = "VAUBAN_OIDC_REQUIRED_ACR")]
    pub oidc_required_acr: Option<String>,
}

impl ProviderSettings {
    /// The configured provider, returning the browser under `public_url`; none if unconfigured.
    pub fn provider(
        &self,
        public_url: Option<&str>,
    ) -> Result<Option<OpenIdProvider>, Box<dyn std::error::Error>> {
        let Some(issuer) = &self.oidc_issuer else {
            return Ok(None);
        };
        let incomplete = "VAUBAN_OIDC_ISSUER needs VAUBAN_PUBLIC_URL, VAUBAN_OIDC_CLIENT_ID and \
                          VAUBAN_OIDC_CLIENT_SECRET";
        let (Some(public_url), Some(client_id), Some(client_secret)) =
            (public_url, &self.oidc_client_id, &self.oidc_client_secret)
        else {
            return Err(incomplete.into());
        };
        let redirect_uri = format!(
            "{}{PROVIDER_SIGN_IN_CALLBACK}",
            public_url.trim_end_matches('/')
        );
        let provider = OpenIdProvider::new(
            issuer,
            client_id,
            client_secret,
            &redirect_uri,
            &self.oidc_name_claim,
        )?;
        Ok(Some(provider))
    }
}

/// The keys TOTP secrets are kept encrypted under: read by serve to enrol and verify, by maintain
/// to reseal under the newest.
#[derive(clap::Args)]
pub struct TotpSettings {
    /// The keys, as `id=base64` of 32 bytes, comma-separated: the first encrypts, every one
    /// decrypts, so a key is rotated by listing a new one first; unset, nothing can be enrolled.
    #[arg(long, env = "VAUBAN_TOTP_KEYS", hide_env_values = true)]
    totp_keys: Option<String>,
}

impl TotpSettings {
    pub fn keyring(&self) -> Result<TotpKeyring, Box<dyn std::error::Error>> {
        Ok(match &self.totp_keys {
            Some(keys) => keys
                .parse()
                .map_err(|error| format!("VAUBAN_TOTP_KEYS: {error}"))?,
            None => TotpKeyring::empty(),
        })
    }
}

/// How long a web session lives: read by serve to end one, by maintain to purge it.
#[derive(clap::Args)]
pub struct LifetimeSettings {
    /// Seconds a session lives unused; eight hours unless set.
    #[arg(long, env = "VAUBAN_SESSION_IDLE_SECONDS")]
    session_idle_seconds: Option<u64>,
    /// Seconds a session lives at most, however much it is used; seven days unless set.
    #[arg(long, env = "VAUBAN_SESSION_ABSOLUTE_SECONDS")]
    session_absolute_seconds: Option<u64>,
}

impl LifetimeSettings {
    pub fn lifetime(&self) -> SessionLifetime {
        let default = SessionLifetime::default();
        SessionLifetime {
            idle: self
                .session_idle_seconds
                .map_or(default.idle, Duration::from_secs),
            absolute: self
                .session_absolute_seconds
                .map_or(default.absolute, Duration::from_secs),
        }
    }
}

/// The audit record's partitions, kept as the migration role — the only one holding DDL.
#[derive(clap::Args)]
pub struct AuditSettings {
    #[arg(long, env = "VAUBAN_MIGRATION_DATABASE_URL", hide_env_values = true)]
    pub migration_database_url: String,
    /// The audit record, connected as the role that can only insert and read it.
    #[arg(long, env = "VAUBAN_AUDIT_DATABASE_URL", hide_env_values = true)]
    pub audit_database_url: String,
    /// Months of audit record kept before their partitions are dropped; unset keeps them all.
    #[arg(long, env = "VAUBAN_AUDIT_RETENTION_MONTHS")]
    pub audit_retention_months: Option<u16>,
}

/// Who a bearer token names, where the install issues tokens; nobody where it issues none.
pub struct Bearers(Option<TokenIdentity<PostgresTokens>>);

impl Identity for Bearers {
    async fn resolve(&self, bearer: &str) -> Result<Option<Caller>, IdentityError> {
        match &self.0 {
            Some(identity) => identity.resolve(bearer).await,
            None => Ok(None),
        }
    }
}

/// The keys `VAUBAN_TOKEN_SIGNING_KEYS` lists.
pub fn signing_keys(listed: &str) -> Result<SigningKeys, String> {
    listed
        .parse()
        .map_err(|error: InvalidSigningKeys| format!("VAUBAN_TOKEN_SIGNING_KEYS: {error}"))
}

pub fn bearers(pool: &PgPool, listed: Option<&str>) -> Result<Bearers, String> {
    let keys = listed.map(signing_keys).transpose()?;
    Ok(Bearers(keys.map(|keys| {
        TokenIdentity::new(PostgresTokens::new(pool.clone()), keys, DEFAULT_LIFETIME)
    })))
}
