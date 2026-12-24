//! The artefacts whose latest verdict in a repository was judged on a supplied SBOM.

use sqlx::PgPool;
use vauban_policy_contract::{ArtefactsJudgedOnClaims, JudgedOnClaims, JudgedOnClaimsUnavailable};

pub struct PostgresJudgedOnClaims {
    pool: PgPool,
}

impl PostgresJudgedOnClaims {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl ArtefactsJudgedOnClaims for PostgresJudgedOnClaims {
    async fn judged_on_claims(&self) -> Result<Vec<JudgedOnClaims>, JudgedOnClaimsUnavailable> {
        let rows = sqlx::query!(
            "SELECT DISTINCT on_claims.repository, on_claims.artefact_digest
               FROM verdict on_claims
              WHERE on_claims.is_judged_on_claims
                AND NOT EXISTS (
                    SELECT 1 FROM verdict since
                     WHERE since.repository = on_claims.repository
                       AND since.artefact_digest = on_claims.artefact_digest
                       AND NOT since.is_judged_on_claims
                       AND since.kept_at > on_claims.kept_at)"
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| JudgedOnClaimsUnavailable(Box::new(error)))?;
        Ok(rows
            .into_iter()
            .map(|row| JudgedOnClaims {
                repository: row.repository,
                digest: row.artefact_digest,
            })
            .collect())
    }
}
