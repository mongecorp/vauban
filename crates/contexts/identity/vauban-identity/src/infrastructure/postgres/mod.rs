//! Principals and sessions kept in PostgreSQL.

mod principals;
mod sessions;

pub use principals::PostgresPrincipals;
pub use sessions::PostgresSessions;

use crate::application::IdentityStoreError;

fn store_error(error: sqlx::Error) -> IdentityStoreError {
    IdentityStoreError(error.to_string())
}
