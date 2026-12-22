use sqlx::PgPool;

use crate::application::port::{InForce, VersionsInForce, VersionsInForceError};

pub struct PostgresVersionsInForce {
    pool: PgPool,
}

impl PostgresVersionsInForce {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl VersionsInForce for PostgresVersionsInForce {
    async fn in_force(&self) -> Result<InForce, VersionsInForceError> {
        sqlx::query_as!(
            InForce,
            r#"SELECT (SELECT coalesce(max(version), 0) FROM policy) AS "policy_version!",
                      (SELECT coalesce(max(version), 0) FROM waiver_set) AS "waiver_set_version!""#,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| VersionsInForceError(Box::new(error)))
    }
}
