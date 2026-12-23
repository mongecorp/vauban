//! What each advisory reaches, kept in PostgreSQL by what each artefact last counted toward it.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::{PgConnection, PgPool};

use vauban_registry::contract::ArtefactHoldings;
use vauban_storage::contract::Digest;

use crate::application::counted_by_authority;
use crate::application::port::{ExposureError, Exposures};
use crate::domain::{AdvisoryKey, ArtefactExposure, ExposureChange, FoundFacts, HeldCount};

pub struct PostgresExposures {
    pool: PgPool,
}

impl PostgresExposures {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Exposures for PostgresExposures {
    async fn refresh(
        &self,
        digest: &Digest,
        holdings: &impl ArtefactHoldings,
    ) -> Result<(), ExposureError> {
        let digest = digest.to_string();
        let digest = digest.as_str();
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!(
            "SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))",
            RECOUNT
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        sqlx::query!(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 1))",
            digest
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let held = counted_by_authority(&holdings.held(&[digest.parse()?]).await?);
        let before = counted_before(&mut transaction, digest).await?;
        let now = ArtefactExposure {
            advisories: if held.is_empty() {
                BTreeMap::new()
            } else {
                found_in(&mut transaction, digest).await?
            },
            held,
        }
        .leaving_unknown_as_in(&before);
        if before == now {
            return Ok(());
        }
        let changes = before.changes_to(&now);
        lock_advisories(&mut transaction, &changes).await?;
        apply(&mut transaction, &changes).await?;
        apply_in_all(&mut transaction, &changes).await?;
        keep_first_found(&mut transaction, &changes).await?;
        keep(&mut transaction, digest, &now).await?;
        transaction.commit().await.map_err(unavailable)
    }

    async fn recount(&self) -> Result<(), ExposureError> {
        let mut transaction = self.alone().await?;
        recount_in(&mut transaction).await?;
        transaction.commit().await.map_err(unavailable)
    }

    async fn recount_drifted(&self) -> Result<bool, ExposureError> {
        let mut looking = self.pool.acquire().await.map_err(unavailable)?;
        if !has_drifted(&mut looking).await? {
            return Ok(false);
        }
        drop(looking);
        let mut transaction = self.alone().await?;
        if !has_drifted(&mut transaction).await? {
            return Ok(false);
        }
        recount_in(&mut transaction).await?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(true)
    }
}

impl PostgresExposures {
    /// A transaction no refresh or recount runs beside.
    async fn alone(&self) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, ExposureError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            RECOUNT
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        Ok(transaction)
    }
}

/// A release that kept no severity or fix has counted an artefact, or counted one out, leaving the
/// fixes kept other than what the artefacts add up to.
async fn has_drifted(connection: &mut PgConnection) -> Result<bool, ExposureError> {
    sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM exposed_advisory WHERE is_fixed IS NULL)
               OR (SELECT coalesce(sum(fixed), 0) FROM advisory_exposure_total)
                  <> (SELECT coalesce(sum(held.holdings), 0)
                        FROM exposed_advisory AS exposed
                        JOIN held_digest AS held ON held.digest = exposed.digest
                       WHERE exposed.is_fixed) AS "has_drifted!""#
    )
    .fetch_one(connection)
    .await
    .map_err(unavailable)
}

/// Reads from the findings what is unknown of the advisories artefacts counted toward; one no
/// longer found is left without severity or fix, for its artefact's refresh to take out.
async fn learn_unknown(connection: &mut PgConnection) -> Result<(), ExposureError> {
    sqlx::query!(
        "UPDATE exposed_advisory AS exposed
            SET (severity, is_fixed) =
                (SELECT max(severity), coalesce(bool_or(fixed_version IS NOT NULL), false)
                   FROM finding
                  WHERE artefact_digest = exposed.digest AND feed = exposed.feed
                    AND advisory_id = exposed.advisory_id)
          WHERE is_fixed IS NULL"
    )
    .execute(connection)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Counts what every advisory reaches from what each artefact last counted toward it, once what was
/// unknown of it is learnt.
async fn recount_in(connection: &mut PgConnection) -> Result<(), ExposureError> {
    learn_unknown(connection).await?;
    sqlx::query!("DELETE FROM advisory_exposure")
        .execute(&mut *connection)
        .await
        .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO advisory_exposure (feed, advisory_id, authority, affected, released, severity,
                                        fixed)
         SELECT exposed.feed, exposed.advisory_id, held.authority, sum(held.holdings),
                sum(held.released_holdings), max(exposed.severity),
                coalesce(sum(held.holdings) FILTER (WHERE exposed.is_fixed), 0)
           FROM exposed_advisory AS exposed
           JOIN held_digest AS held ON held.digest = exposed.digest
          GROUP BY exposed.feed, exposed.advisory_id, held.authority"
    )
    .execute(&mut *connection)
    .await
    .map_err(unavailable)?;
    sqlx::query!("DELETE FROM advisory_exposure_total")
        .execute(&mut *connection)
        .await
        .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO advisory_exposure_total (feed, advisory_id, affected, released, severity,
                                              fixed)
         SELECT feed, advisory_id, sum(affected), sum(released), max(severity), sum(fixed)
           FROM advisory_exposure GROUP BY feed, advisory_id"
    )
    .execute(connection)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// The lock a recount takes alone and every refresh takes shared.
const RECOUNT: &str = "advisory_exposure";

/// What the artefact counted toward when it was last refreshed.
async fn counted_before(
    connection: &mut PgConnection,
    digest: &str,
) -> Result<ArtefactExposure, ExposureError> {
    let held = sqlx::query!(
        "SELECT authority, holdings, released_holdings FROM held_digest WHERE digest = $1",
        digest
    )
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?;
    let advisories = sqlx::query!(
        "SELECT feed, advisory_id, severity, is_fixed FROM exposed_advisory WHERE digest = $1",
        digest
    )
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?;
    Ok(ArtefactExposure {
        advisories: advisories
            .into_iter()
            .map(|row| {
                let key = AdvisoryKey {
                    feed: row.feed,
                    advisory_id: row.advisory_id,
                };
                let facts = FoundFacts {
                    severity: row.severity,
                    is_fixed: row.is_fixed,
                };
                (key, facts)
            })
            .collect(),
        held: held
            .into_iter()
            .map(|row| {
                let count = HeldCount {
                    holdings: row.holdings,
                    released: row.released_holdings,
                };
                (row.authority, count)
            })
            .collect(),
    })
}

async fn found_in(
    connection: &mut PgConnection,
    digest: &str,
) -> Result<BTreeMap<AdvisoryKey, FoundFacts>, ExposureError> {
    let found = sqlx::query!(
        r#"SELECT feed, advisory_id, max(severity) AS severity,
                  bool_or(fixed_version IS NOT NULL) AS "is_fixed!"
             FROM finding WHERE artefact_digest = $1 GROUP BY feed, advisory_id"#,
        digest
    )
    .fetch_all(connection)
    .await
    .map_err(unavailable)?;
    Ok(found
        .into_iter()
        .map(|row| {
            let key = AdvisoryKey {
                feed: row.feed,
                advisory_id: row.advisory_id,
            };
            let facts = FoundFacts {
                severity: row.severity,
                is_fixed: Some(row.is_fixed),
            };
            (key, facts)
        })
        .collect())
}

/// Takes the lock of each advisory changed, in key order.
async fn lock_advisories(
    connection: &mut PgConnection,
    changes: &[ExposureChange],
) -> Result<(), ExposureError> {
    let advisories: BTreeSet<&AdvisoryKey> =
        changes.iter().map(|change| &change.advisory).collect();
    let (feeds, ids): (Vec<&str>, Vec<&str>) = advisories
        .iter()
        .map(|advisory| (advisory.feed.as_str(), advisory.advisory_id.as_str()))
        .unzip();
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended(feed || ':' || advisory_id, 0))
           FROM unnest($1::text[], $2::text[]) AS changed (feed, advisory_id)",
        &feeds as &[&str],
        &ids as &[&str],
    )
    .execute(connection)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Changes the holdings each advisory reaches under each authority, none kept once it reaches none.
async fn apply(
    connection: &mut PgConnection,
    changes: &[ExposureChange],
) -> Result<(), ExposureError> {
    let authorities: Vec<uuid::Uuid> = changes.iter().map(|change| change.authority).collect();
    let feeds: Vec<&str> = changes.iter().map(|c| c.advisory.feed.as_str()).collect();
    let ids: Vec<&str> = changes
        .iter()
        .map(|c| c.advisory.advisory_id.as_str())
        .collect();
    let holdings: Vec<i64> = changes.iter().map(|change| change.holdings).collect();
    let released: Vec<i64> = changes.iter().map(|change| change.released).collect();
    let fixed: Vec<i64> = changes.iter().map(|change| change.fixed).collect();
    let severities: Vec<Option<&str>> = changes.iter().map(severity_of).collect();
    let are_found: Vec<bool> = changes
        .iter()
        .map(|change| change.found.is_some())
        .collect();
    sqlx::query!(
        "UPDATE advisory_exposure AS exposure
            SET affected = exposure.affected + changed.holdings,
                released = exposure.released + changed.released,
                fixed = exposure.fixed + changed.fixed,
                severity = CASE WHEN changed.is_found THEN changed.severity
                                ELSE exposure.severity END
           FROM unnest($1::uuid[], $2::text[], $3::text[], $4::int8[], $5::int8[], $6::int8[],
                       $7::text[], $8::bool[])
                AS changed (authority, feed, advisory_id, holdings, released, fixed, severity,
                            is_found)
          WHERE exposure.authority = changed.authority AND exposure.feed = changed.feed
            AND exposure.advisory_id = changed.advisory_id",
        &authorities,
        &feeds as &[&str],
        &ids as &[&str],
        &holdings,
        &released,
        &fixed,
        &severities as &[Option<&str>],
        &are_found,
    )
    .execute(&mut *connection)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO advisory_exposure (feed, advisory_id, authority, affected, released, fixed,
                                        severity)
         SELECT changed.feed, changed.advisory_id, changed.authority, changed.holdings,
                changed.released, changed.fixed, changed.severity
           FROM unnest($1::uuid[], $2::text[], $3::text[], $4::int8[], $5::int8[], $6::int8[],
                       $7::text[])
                AS changed (authority, feed, advisory_id, holdings, released, fixed, severity)
          WHERE NOT EXISTS (
                SELECT 1 FROM advisory_exposure AS exposure
                 WHERE exposure.authority = changed.authority AND exposure.feed = changed.feed
                   AND exposure.advisory_id = changed.advisory_id)",
        &authorities,
        &feeds as &[&str],
        &ids as &[&str],
        &holdings,
        &released,
        &fixed,
        &severities as &[Option<&str>],
    )
    .execute(&mut *connection)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "DELETE FROM advisory_exposure AS exposure
          USING unnest($1::uuid[], $2::text[], $3::text[]) AS changed (authority, feed, advisory_id)
          WHERE exposure.authority = changed.authority AND exposure.feed = changed.feed
            AND exposure.advisory_id = changed.advisory_id AND exposure.affected = 0",
        &authorities,
        &feeds as &[&str],
        &ids as &[&str],
    )
    .execute(connection)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Changes the holdings each advisory reaches under every authority, none kept once it reaches
/// none.
async fn apply_in_all(
    connection: &mut PgConnection,
    changes: &[ExposureChange],
) -> Result<(), ExposureError> {
    let mut totals: BTreeMap<&AdvisoryKey, ExposureChange> = BTreeMap::new();
    for change in changes {
        totals
            .entry(&change.advisory)
            .and_modify(|total| {
                total.holdings += change.holdings;
                total.released += change.released;
                total.fixed += change.fixed;
            })
            .or_insert_with(|| change.clone());
    }
    let feeds: Vec<&str> = totals
        .keys()
        .map(|advisory| advisory.feed.as_str())
        .collect();
    let ids: Vec<&str> = totals.keys().map(|a| a.advisory_id.as_str()).collect();
    let holdings: Vec<i64> = totals.values().map(|total| total.holdings).collect();
    let released: Vec<i64> = totals.values().map(|total| total.released).collect();
    let fixed: Vec<i64> = totals.values().map(|total| total.fixed).collect();
    let severities: Vec<Option<&str>> = totals.values().map(severity_of).collect();
    let are_found: Vec<bool> = totals.values().map(|total| total.found.is_some()).collect();
    sqlx::query!(
        "UPDATE advisory_exposure_total AS total
            SET affected = total.affected + changed.holdings,
                released = total.released + changed.released,
                fixed = total.fixed + changed.fixed,
                severity = CASE WHEN changed.is_found THEN changed.severity
                                ELSE total.severity END
           FROM unnest($1::text[], $2::text[], $3::int8[], $4::int8[], $5::int8[], $6::text[],
                       $7::bool[])
                AS changed (feed, advisory_id, holdings, released, fixed, severity, is_found)
          WHERE total.feed = changed.feed AND total.advisory_id = changed.advisory_id",
        &feeds as &[&str],
        &ids as &[&str],
        &holdings,
        &released,
        &fixed,
        &severities as &[Option<&str>],
        &are_found,
    )
    .execute(&mut *connection)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO advisory_exposure_total (feed, advisory_id, affected, released, fixed,
                                              severity)
         SELECT changed.feed, changed.advisory_id, changed.holdings, changed.released,
                changed.fixed, changed.severity
           FROM unnest($1::text[], $2::text[], $3::int8[], $4::int8[], $5::int8[], $6::text[])
                AS changed (feed, advisory_id, holdings, released, fixed, severity)
          WHERE NOT EXISTS (
                SELECT 1 FROM advisory_exposure_total AS total
                 WHERE total.feed = changed.feed AND total.advisory_id = changed.advisory_id)",
        &feeds as &[&str],
        &ids as &[&str],
        &holdings,
        &released,
        &fixed,
        &severities as &[Option<&str>],
    )
    .execute(&mut *connection)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "DELETE FROM advisory_exposure_total AS total
          USING unnest($1::text[], $2::text[]) AS changed (feed, advisory_id)
          WHERE total.feed = changed.feed AND total.advisory_id = changed.advisory_id
            AND total.affected = 0",
        &feeds as &[&str],
        &ids as &[&str],
    )
    .execute(connection)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Keeps the advisory set in force for each advisory that reaches more holdings under an authority,
/// unless one is already kept from when it first did.
async fn keep_first_found(
    connection: &mut PgConnection,
    changes: &[ExposureChange],
) -> Result<(), ExposureError> {
    let reached: Vec<&ExposureChange> = changes
        .iter()
        .filter(|change| change.holdings > 0)
        .collect();
    let authorities: Vec<uuid::Uuid> = reached.iter().map(|change| change.authority).collect();
    let feeds: Vec<&str> = reached.iter().map(|c| c.advisory.feed.as_str()).collect();
    let ids: Vec<&str> = reached
        .iter()
        .map(|c| c.advisory.advisory_id.as_str())
        .collect();
    sqlx::query!(
        "INSERT INTO advisory_first_found (feed, advisory_id, authority, first_found_in)
         SELECT reached.feed, reached.advisory_id, reached.authority,
                (SELECT coalesce(max(version), 0) FROM advisory_set
                  WHERE committed_at IS NOT NULL)
           FROM unnest($1::text[], $2::text[], $3::uuid[]) AS reached (feed, advisory_id, authority)
         ON CONFLICT DO NOTHING",
        &feeds as &[&str],
        &ids as &[&str],
        &authorities,
    )
    .execute(connection)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Keeps what the artefact counts toward now, to be found by its next refresh.
async fn keep(
    connection: &mut PgConnection,
    digest: &str,
    now: &ArtefactExposure,
) -> Result<(), ExposureError> {
    let authorities: Vec<uuid::Uuid> = now.held.keys().copied().collect();
    let holdings: Vec<i64> = now.held.values().map(|count| count.holdings).collect();
    let released: Vec<i64> = now.held.values().map(|count| count.released).collect();
    let feeds: Vec<&str> = now.advisories.keys().map(|a| a.feed.as_str()).collect();
    let severities: Vec<Option<&str>> = now
        .advisories
        .values()
        .map(|found| found.severity.as_deref())
        .collect();
    let are_fixed: Vec<Option<bool>> = now
        .advisories
        .values()
        .map(|found| found.is_fixed)
        .collect();
    let ids: Vec<&str> = now
        .advisories
        .keys()
        .map(|a| a.advisory_id.as_str())
        .collect();
    sqlx::query!("DELETE FROM held_digest WHERE digest = $1", digest)
        .execute(&mut *connection)
        .await
        .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO held_digest (digest, authority, holdings, released_holdings)
         SELECT $1, authority, holdings, released
           FROM unnest($2::uuid[], $3::int8[], $4::int8[]) AS held (authority, holdings, released)",
        digest,
        &authorities,
        &holdings,
        &released,
    )
    .execute(&mut *connection)
    .await
    .map_err(unavailable)?;
    sqlx::query!("DELETE FROM exposed_advisory WHERE digest = $1", digest)
        .execute(&mut *connection)
        .await
        .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO exposed_advisory (digest, feed, advisory_id, severity, is_fixed)
         SELECT $1, feed, advisory_id, severity, is_fixed
           FROM unnest($2::text[], $3::text[], $4::text[], $5::bool[])
                AS found (feed, advisory_id, severity, is_fixed)",
        digest,
        &feeds as &[&str],
        &ids as &[&str],
        &severities as &[Option<&str>],
        &are_fixed as &[Option<bool>],
    )
    .execute(connection)
    .await
    .map_err(unavailable)?;
    Ok(())
}

fn severity_of(change: &ExposureChange) -> Option<&str> {
    change.found.as_ref()?.severity.as_deref()
}

fn unavailable(error: sqlx::Error) -> ExposureError {
    ExposureError::Unavailable(Box::new(error))
}
