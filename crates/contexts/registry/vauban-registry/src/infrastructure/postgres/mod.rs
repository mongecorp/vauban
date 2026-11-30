//! The registry kept in PostgreSQL.

mod manifests;
mod repositories;

pub use manifests::PostgresManifests;
pub use repositories::PostgresRepositories;
