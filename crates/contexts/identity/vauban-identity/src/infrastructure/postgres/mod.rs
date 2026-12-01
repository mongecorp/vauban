//! Principals and sessions kept in PostgreSQL.

mod grants;
mod principals;
mod sessions;
mod throttle;

pub use grants::PostgresGrants;
pub use principals::PostgresPrincipals;
pub use sessions::PostgresSessions;
pub use throttle::PostgresSignInThrottle;

use crate::application::IdentityStoreError;

fn store_error(error: sqlx::Error) -> IdentityStoreError {
    IdentityStoreError(error.to_string())
}
