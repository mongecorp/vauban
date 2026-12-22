//! What re-evaluation remembers in PostgreSQL: the verdicts before a set, and the released
//! artefacts that became non-compliant under it.

use sqlx::PgPool;

use time::OffsetDateTime;

use crate::application::port::{BecameNonCompliant, Reevaluations, ReevaluationsError};
use crate::contract::{BecameNonCompliantSince, NonComplianceActivity, PolicyStateUnavailable};
use crate::domain::{DenialRef, VerdictKey};

pub struct PostgresReevaluations {
    pool: PgPool,
}

impl PostgresReevaluations {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Reevaluations for PostgresReevaluations {
    async fn were_non_compliant_before(
        &self,
        keys: &[VerdictKey],
    ) -> Result<Vec<Option<bool>>, ReevaluationsError> {
        let repositories: Vec<String> = keys.iter().map(|key| key.repository.clone()).collect();
        let digests: Vec<String> = keys.iter().map(|key| key.artefact_digest.clone()).collect();
        let sets: Vec<i64> = keys.iter().map(|key| key.advisory_set_version).collect();
        sqlx::query_scalar!(
            r#"SELECT (SELECT v.state = 'non_compliant' FROM verdict v
                       WHERE v.repository = k.repository AND v.artefact_digest = k.digest
                         AND v.advisory_set_version < k.advisory_set
                       ORDER BY v.advisory_set_version DESC, v.policy_version DESC,
                                v.waiver_set_version DESC, v.artefact_facts_version DESC,
                                v.matched_facts_version DESC, v.provenance_revision DESC
                       LIMIT 1) AS was_non_compliant
               FROM unnest($1::text[], $2::text[], $3::bigint[])
                    WITH ORDINALITY AS k(repository, digest, advisory_set, n)
               ORDER BY k.n"#,
            &repositories,
            &digests,
            &sets,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn became_non_compliant(
        &self,
        became: &[BecameNonCompliant],
    ) -> Result<(), ReevaluationsError> {
        let sets: Vec<i64> = became.iter().map(|became| became.advisory_set).collect();
        let repositories: Vec<&str> = became
            .iter()
            .map(|became| became.repository.as_str())
            .collect();
        let digests: Vec<&str> = became
            .iter()
            .map(|became| became.artefact_digest.as_str())
            .collect();
        let authorities: Vec<uuid::Uuid> = became.iter().map(|became| became.authority).collect();
        let denials: Vec<&str> = became.iter().map(|became| became.denial.as_str()).collect();
        sqlx::query!(
            "INSERT INTO became_non_compliant
               (advisory_set_version, repository, artefact_digest, authority, denial_ref)
             SELECT * FROM unnest($1::bigint[], $2::text[], $3::text[], $4::uuid[], $5::text[])
              ORDER BY 1, 2, 3
             ON CONFLICT DO NOTHING",
            &sets,
            &repositories as &[&str],
            &digests as &[&str],
            &authorities,
            &denials as &[&str],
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

impl NonComplianceActivity for PostgresReevaluations {
    async fn became_non_compliant_since(
        &self,
        since: OffsetDateTime,
    ) -> Result<BecameNonCompliantSince, PolicyStateUnavailable> {
        let row = sqlx::query!(
            r#"SELECT count(DISTINCT (b.repository, b.artefact_digest)) AS "artefacts!",
                      max(b.advisory_set_version) AS latest_advisory_set
                 FROM became_non_compliant b
                 JOIN denial d ON d.ref = b.denial_ref
                WHERE d.created_at >= $1"#,
            since,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| PolicyStateUnavailable(Box::new(error)))?;
        Ok(BecameNonCompliantSince {
            artefacts: u64::try_from(row.artefacts).expect("a count is never negative"),
            latest_advisory_set: row.latest_advisory_set,
        })
    }
}
