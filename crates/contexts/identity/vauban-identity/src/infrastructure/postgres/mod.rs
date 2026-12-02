//! Principals and sessions kept in PostgreSQL.

mod grants;
mod invitations;
mod principals;
mod sessions;
mod throttle;
mod tokens;

pub use grants::PostgresGrants;
pub use invitations::PostgresInvitations;
pub use principals::PostgresPrincipals;
pub use sessions::PostgresSessions;
pub use throttle::PostgresSignInThrottle;
pub use tokens::PostgresTokens;

use crate::application::IdentityStoreError;

fn store_error(error: sqlx::Error) -> IdentityStoreError {
    IdentityStoreError(error.to_string())
}
