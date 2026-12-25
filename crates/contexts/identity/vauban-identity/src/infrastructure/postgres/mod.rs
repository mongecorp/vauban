//! Principals and sessions kept in PostgreSQL.

mod access;
mod audit_names;
mod awaited_grants;
mod declared_service_accounts;
mod declared_tokens;
mod enrolment;
mod grants;
mod invitations;
mod passkey_ceremonies;
mod passkeys;
mod password_resets;
mod pending_sessions;
mod principals;
mod provider_principals;
mod provider_sign_ins;
mod recovery_codes;
mod second_factor_policy;
mod second_factor_reset;
mod sessions;
mod sign_ups;
mod throttle;
mod tokens;
mod totp_factors;

pub use access::PostgresPersonAccess;
pub use audit_names::PostgresAuditNames;
pub use declared_service_accounts::PostgresDeclaredServiceAccounts;
pub use declared_tokens::PostgresDeclaredTokens;
pub use grants::PostgresGrants;
pub use invitations::PostgresInvitations;
pub use passkey_ceremonies::PostgresPasskeyCeremonies;
pub use passkeys::PostgresPasskeys;
pub use password_resets::PostgresPasswordResets;
pub use pending_sessions::PostgresPendingSessions;
pub use principals::PostgresPrincipals;
pub use provider_principals::PostgresProviderPrincipals;
pub use provider_sign_ins::PostgresProviderSignIns;
pub use recovery_codes::PostgresRecoveryCodes;
pub use second_factor_policy::PostgresSecondFactorPolicy;
pub use second_factor_reset::PostgresSecondFactorReset;
pub use sessions::PostgresSessions;
pub use sign_ups::PostgresSignUps;
pub use throttle::PostgresSignInThrottle;
pub use tokens::PostgresTokens;
pub use totp_factors::PostgresTotpFactors;

use crate::application::IdentityStoreError;
use crate::domain::FactorName;

fn store_error(error: sqlx::Error) -> IdentityStoreError {
    IdentityStoreError(error.to_string())
}

fn name_from_column(name: Option<String>) -> Result<Option<FactorName>, IdentityStoreError> {
    name.map(|name| {
        name.parse().map_err(|error| {
            IdentityStoreError(format!("a stored factor name is invalid: {error}"))
        })
    })
    .transpose()
}
