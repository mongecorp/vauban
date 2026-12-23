//! The verdicts asked for and not answered yet, each announced once in the outbox while asked.

use std::collections::HashSet;

use sqlx::PgPool;
use vauban_policy_contract::{HeldArtefact, VERDICTS_WANTED, VerdictsWanted, WantedVerdict};

use crate::application::port::{VerdictRequests, VerdictsUnasked};

/// How long a request is left to its delivery before a page may ask again.
const GIVEN_UP_AFTER_SECONDS: f64 = 600.0;

pub struct PostgresVerdictRequests {
    pool: PgPool,
}

impl PostgresVerdictRequests {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl VerdictRequests for PostgresVerdictRequests {
    async fn want(&self, held: &[HeldArtefact], at_most: usize) -> Result<(), VerdictsUnasked> {
        let mut seen = HashSet::new();
        let (repositories, digests): (Vec<&str>, Vec<&str>) = held
            .iter()
            .map(|held| (held.repository.as_str(), held.digest.as_str()))
            .filter(|asked| seen.insert(*asked))
            .unzip();
        let at_most = i64::try_from(at_most).unwrap_or(i64::MAX);
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let asked = sqlx::query_as!(
            WantedVerdict,
            r#"INSERT INTO verdict_wanted (repository, artefact_digest)
               SELECT repository, digest FROM (
                 SELECT asked.repository, asked.digest
                   FROM unnest($1::text[], $2::text[]) WITH ORDINALITY
                          AS asked(repository, digest, position)
                  WHERE NOT EXISTS (
                    SELECT 1 FROM verdict_wanted live
                     WHERE live.repository = asked.repository AND live.artefact_digest = asked.digest
                       AND live.asked_at >= now() - make_interval(secs => $3))
                  ORDER BY asked.position
                  LIMIT $4
               ) AS next
               ORDER BY repository, digest
               ON CONFLICT (repository, artefact_digest) DO UPDATE SET asked_at = now()
                 WHERE verdict_wanted.asked_at < now() - make_interval(secs => $3)
               RETURNING repository, artefact_digest AS digest"#,
            &repositories as &[&str],
            &digests as &[&str],
            GIVEN_UP_AFTER_SECONDS,
            at_most,
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if !asked.is_empty() {
            let wanted = VerdictsWanted { artefacts: asked };
            vauban_outbox::enqueue(&mut transaction, VERDICTS_WANTED, &wanted)
                .await
                .map_err(unavailable)?;
        }
        transaction.commit().await.map_err(unavailable)
    }

    async fn forget(&self, answered: &[WantedVerdict]) -> Result<(), VerdictsUnasked> {
        let (repositories, digests): (Vec<&str>, Vec<&str>) = answered
            .iter()
            .map(|answered| (answered.repository.as_str(), answered.digest.as_str()))
            .unzip();
        sqlx::query!(
            "DELETE FROM verdict_wanted
              WHERE (repository, artefact_digest) IN (
                SELECT repository, artefact_digest FROM verdict_wanted
                 WHERE (repository, artefact_digest) IN (SELECT * FROM unnest($1::text[], $2::text[]))
                 ORDER BY repository, artefact_digest
                   FOR UPDATE)",
            &repositories as &[&str],
            &digests as &[&str],
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> VerdictsUnasked {
    VerdictsUnasked(Box::new(error))
}
