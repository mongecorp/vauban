//! Removes from PostgreSQL the verdicts a newer one took the place of.

use sqlx::PgPool;
use time::OffsetDateTime;

use crate::application::port::{SupersededVerdicts, SupersededVerdictsError, VerdictsRemoved};
use crate::domain::VerdictKey;

pub struct PostgresSupersededVerdicts {
    pool: PgPool,
}

impl PostgresSupersededVerdicts {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SupersededVerdicts for PostgresSupersededVerdicts {
    /// A verdict being replaced meanwhile is left for the next run rather than waited for.
    async fn remove_among(
        &self,
        after: Option<&VerdictKey>,
        count: i64,
        superseded_before: OffsetDateTime,
    ) -> Result<VerdictsRemoved, SupersededVerdictsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        // Compiling the statement takes PostgreSQL ten times as long as running it.
        sqlx::query!("SET LOCAL jit = off")
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        let last = sqlx::query!(
            r#"WITH page AS MATERIALIZED (
                 SELECT v.ctid AS at, v.* FROM verdict v
                  WHERE (v.repository, v.artefact_digest, v.artefact_facts_version,
                         v.matched_facts_version, v.provenance_revision, v.policy_version,
                         v.waiver_set_version) > ($1, $2, $3, $4, $5, $6, $7)
                  ORDER BY v.repository, v.artefact_digest, v.artefact_facts_version,
                           v.matched_facts_version, v.provenance_revision, v.policy_version,
                           v.waiver_set_version
                  LIMIT $8),
               spared AS (
                 SELECT latest.at
                   FROM (SELECT DISTINCT repository, artefact_digest FROM page) judged
                  CROSS JOIN LATERAL (
                    (SELECT v.ctid AS at FROM verdict v
                      WHERE v.repository = judged.repository
                        AND v.artefact_digest = judged.artefact_digest
                      ORDER BY v.advisory_set_version DESC, v.policy_version DESC,
                               v.waiver_set_version DESC, v.artefact_facts_version DESC,
                               v.matched_facts_version DESC, v.provenance_revision DESC
                      LIMIT 1)
                    UNION ALL
                    (SELECT v.ctid FROM verdict v
                      WHERE v.repository = judged.repository
                        AND v.artefact_digest = judged.artefact_digest
                        AND v.advisory_set_version <
                            (SELECT max(kept.advisory_set_version) FROM verdict kept
                              WHERE kept.repository = judged.repository
                                AND kept.artefact_digest = judged.artefact_digest)
                      ORDER BY v.advisory_set_version DESC, v.policy_version DESC,
                               v.waiver_set_version DESC, v.artefact_facts_version DESC,
                               v.matched_facts_version DESC, v.provenance_revision DESC
                      LIMIT 1)) latest),
               superseded AS (
                 SELECT v.ctid AS at
                   FROM page p
                   JOIN verdict v ON v.ctid = p.at
                  WHERE EXISTS (
                          SELECT FROM verdict newer
                           WHERE newer.repository = p.repository
                             AND newer.artefact_digest = p.artefact_digest
                             AND (newer.artefact_facts_version, newer.matched_facts_version,
                                  newer.provenance_revision, newer.policy_version,
                                  newer.waiver_set_version)
                               > (p.artefact_facts_version, p.matched_facts_version,
                                  p.provenance_revision, p.policy_version, p.waiver_set_version)
                             AND newer.matched_facts_version >= p.matched_facts_version
                             AND newer.provenance_revision >= p.provenance_revision
                             AND newer.policy_version >= p.policy_version
                             AND newer.waiver_set_version >= p.waiver_set_version
                             AND newer.kept_at >= p.kept_at AND newer.kept_at < $9)
                    AND p.at NOT IN (SELECT at FROM spared)
                    FOR UPDATE OF v SKIP LOCKED),
               removed AS (
                 DELETE FROM verdict WHERE ctid = ANY (ARRAY(SELECT at FROM superseded))
                 RETURNING 1)
               SELECT (SELECT count(*) FROM removed) AS "removed!", repository, artefact_digest,
                      artefact_facts_version, matched_facts_version, provenance_revision,
                      signing_indexes, policy_version, advisory_set_version, waiver_set_version
                 FROM page
                ORDER BY repository DESC, artefact_digest DESC, artefact_facts_version DESC,
                         matched_facts_version DESC, provenance_revision DESC,
                         policy_version DESC, waiver_set_version DESC
                LIMIT 1"#,
            after.map_or("", |after| &after.repository),
            after.map_or("", |after| &after.artefact_digest),
            after.map_or(0, |after| after.artefact_facts_version),
            after.map_or(0, |after| after.matched_facts_version),
            after.map_or(0, |after| after.provenance_revision),
            after.map_or(0, |after| after.policy_version),
            after.map_or(0, |after| after.waiver_set_version),
            count,
            superseded_before,
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(match last {
            None => VerdictsRemoved {
                removed: 0,
                last: None,
            },
            Some(last) => VerdictsRemoved {
                removed: u64::try_from(last.removed).expect("a count is never negative"),
                last: Some(VerdictKey {
                    repository: last.repository,
                    artefact_digest: last.artefact_digest,
                    artefact_facts_version: last.artefact_facts_version,
                    matched_facts_version: last.matched_facts_version,
                    provenance_revision: last.provenance_revision,
                    signing_indexes: last.signing_indexes,
                    policy_version: last.policy_version,
                    advisory_set_version: last.advisory_set_version,
                    waiver_set_version: last.waiver_set_version,
                }),
            },
        })
    }
}

fn unavailable(error: sqlx::Error) -> SupersededVerdictsError {
    SupersededVerdictsError(Box::new(error))
}
