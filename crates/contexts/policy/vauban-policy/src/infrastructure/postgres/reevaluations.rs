//! What re-evaluation remembers in PostgreSQL: the verdicts before a set, and the released
//! artefacts that became non-compliant under it.

use sqlx::PgPool;

use crate::application::port::{BecameNonCompliant, Reevaluations, ReevaluationsError};
use crate::domain::DenialRef;

pub struct PostgresReevaluations {
    pool: PgPool,
}

impl PostgresReevaluations {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Reevaluations for PostgresReevaluations {
    async fn was_non_compliant_before(
        &self,
        repository: &str,
        digest: &str,
        advisory_set: i64,
    ) -> Result<Option<bool>, ReevaluationsError> {
        let state = sqlx::query_scalar!(
            "SELECT state FROM verdict
             WHERE repository = $1 AND artefact_digest = $2 AND advisory_set_version < $3
             ORDER BY advisory_set_version DESC, policy_version DESC, waiver_set_version DESC,
                      artefact_facts_version DESC
             LIMIT 1",
            repository,
            digest,
            advisory_set,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(state.map(|state| state == "non_compliant"))
    }

    async fn became_non_compliant(
        &self,
        became: &BecameNonCompliant,
    ) -> Result<(), ReevaluationsError> {
        sqlx::query!(
            "INSERT INTO became_non_compliant
               (advisory_set_version, repository, artefact_digest, authority, denial_ref)
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
            became.advisory_set,
            became.repository,
            became.artefact_digest,
            became.authority,
            became.denial.as_str(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn became_under(
        &self,
        advisory_set: i64,
    ) -> Result<Vec<BecameNonCompliant>, ReevaluationsError> {
        sqlx::query!(
            "SELECT repository, artefact_digest, authority, denial_ref
             FROM became_non_compliant WHERE advisory_set_version = $1
             ORDER BY repository, artefact_digest",
            advisory_set,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)
        .map(|rows| {
            rows.into_iter()
                .map(|row| BecameNonCompliant {
                    advisory_set,
                    repository: row.repository,
                    artefact_digest: row.artefact_digest,
                    authority: row.authority,
                    denial: DenialRef::from_kept(row.denial_ref),
                })
                .collect()
        })
    }
}

fn unavailable(error: sqlx::Error) -> ReevaluationsError {
    ReevaluationsError(Box::new(error))
}
