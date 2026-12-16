//! What each advisory reaches, kept in PostgreSQL by what each artefact last counted toward it.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::{PgConnection, PgPool};

use vauban_registry::contract::ArtefactHoldings;
use vauban_storage::contract::Digest;

use crate::application::counted_by_authority;
use crate::application::port::{ExposureError, Exposures};
use crate::domain::{AdvisoryKey, ArtefactExposure, ExposureChange, HeldCount};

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
                BTreeSet::new()
            } else {
                found_in(&mut transaction, digest).await?
            },
            held,
        };
        if before == now {
            return Ok(());
        }
        let changes = before.changes_to(&now);
        lock_advisories(&mut transaction, &changes).await?;
        apply(&mut transaction, &changes).await?;
        apply_in_all(&mut transaction, &changes).await?;
        keep(&mut transaction, digest, &now).await?;
        transaction.commit().await.map_err(unavailable)
    }

    async fn recount(&self) -> Result<(), ExposureError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            RECOUNT
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        sqlx::query!("DELETE FROM advisory_exposure")
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        sqlx::query!(
            "INSERT INTO advisory_exposure (feed, advisory_id, authority, affected, released)
             SELECT exposed.feed, exposed.advisory_id, held.authority, sum(held.holdings),
                    sum(held.released_holdings)
               FROM exposed_advisory AS exposed
               JOIN held_digest AS held ON held.digest = exposed.digest
              GROUP BY exposed.feed, exposed.advisory_id, held.authority"
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        sqlx::query!("DELETE FROM advisory_exposure_total")
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        sqlx::query!(
            "INSERT INTO advisory_exposure_total (feed, advisory_id, affected, released)
             SELECT feed, advisory_id, sum(affected), sum(released) FROM advisory_exposure
              GROUP BY feed, advisory_id"
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)
    }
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
    let advisories = sqlx::query_as!(
        AdvisoryKey,
        "SELECT feed, advisory_id FROM exposed_advisory WHERE digest = $1",
        digest
    )
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?;
    Ok(ArtefactExposure {
        advisories: advisories.into_iter().collect(),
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
) -> Result<BTreeSet<AdvisoryKey>, ExposureError> {
    let found = sqlx::query_as!(
        AdvisoryKey,
        "SELECT DISTINCT feed, advisory_id FROM finding WHERE artefact_digest = $1",
        digest
    )
    .fetch_all(connection)
    .await
    .map_err(unavailable)?;
    Ok(found.into_iter().collect())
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
    sqlx::query!(
        "UPDATE advisory_exposure AS exposure
            SET affected = exposure.affected + changed.holdings,
                released = exposure.released + changed.released
           FROM unnest($1::uuid[], $2::text[], $3::text[], $4::int8[], $5::int8[])
                AS changed (authority, feed, advisory_id, holdings, released)
          WHERE exposure.authority = changed.authority AND exposure.feed = changed.feed
            AND exposure.advisory_id = changed.advisory_id",
        &authorities,
        &feeds as &[&str],
        &ids as &[&str],
        &holdings,
        &released,
    )
    .execute(&mut *connection)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO advisory_exposure (feed, advisory_id, authority, affected, released)
         SELECT changed.feed, changed.advisory_id, changed.authority, changed.holdings,
                changed.released
           FROM unnest($1::uuid[], $2::text[], $3::text[], $4::int8[], $5::int8[])
                AS changed (authority, feed, advisory_id, holdings, released)
          WHERE NOT EXISTS (
                SELECT 1 FROM advisory_exposure AS exposure
                 WHERE exposure.authority = changed.authority AND exposure.feed = changed.feed
                   AND exposure.advisory_id = changed.advisory_id)",
        &authorities,
        &feeds as &[&str],
        &ids as &[&str],
        &holdings,
        &released,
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
    let mut totals: BTreeMap<&AdvisoryKey, HeldCount> = BTreeMap::new();
    for change in changes {
        let total = totals.entry(&change.advisory).or_default();
        total.holdings += change.holdings;
        total.released += change.released;
    }
    let feeds: Vec<&str> = totals
        .keys()
        .map(|advisory| advisory.feed.as_str())
        .collect();
    let ids: Vec<&str> = totals.keys().map(|a| a.advisory_id.as_str()).collect();
    let holdings: Vec<i64> = totals.values().map(|total| total.holdings).collect();
    let released: Vec<i64> = totals.values().map(|total| total.released).collect();
    sqlx::query!(
        "UPDATE advisory_exposure_total AS total
            SET affected = total.affected + changed.holdings,
                released = total.released + changed.released
           FROM unnest($1::text[], $2::text[], $3::int8[], $4::int8[])
                AS changed (feed, advisory_id, holdings, released)
          WHERE total.feed = changed.feed AND total.advisory_id = changed.advisory_id",
        &feeds as &[&str],
        &ids as &[&str],
        &holdings,
        &released,
    )
    .execute(&mut *connection)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO advisory_exposure_total (feed, advisory_id, affected, released)
         SELECT changed.feed, changed.advisory_id, changed.holdings, changed.released
           FROM unnest($1::text[], $2::text[], $3::int8[], $4::int8[])
                AS changed (feed, advisory_id, holdings, released)
          WHERE NOT EXISTS (
                SELECT 1 FROM advisory_exposure_total AS total
                 WHERE total.feed = changed.feed AND total.advisory_id = changed.advisory_id)",
        &feeds as &[&str],
        &ids as &[&str],
        &holdings,
        &released,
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

/// Keeps what the artefact counts toward now, to be found by its next refresh.
async fn keep(
    connection: &mut PgConnection,
    digest: &str,
    now: &ArtefactExposure,
) -> Result<(), ExposureError> {
    let authorities: Vec<uuid::Uuid> = now.held.keys().copied().collect();
    let holdings: Vec<i64> = now.held.values().map(|count| count.holdings).collect();
    let released: Vec<i64> = now.held.values().map(|count| count.released).collect();
    let feeds: Vec<&str> = now.advisories.iter().map(|a| a.feed.as_str()).collect();
    let ids: Vec<&str> = now
        .advisories
        .iter()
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
        "INSERT INTO exposed_advisory (digest, feed, advisory_id)
         SELECT $1, feed, advisory_id FROM unnest($2::text[], $3::text[]) AS found (feed, advisory_id)",
        digest,
        &feeds as &[&str],
        &ids as &[&str],
    )
    .execute(connection)
    .await
    .map_err(unavailable)?;
    Ok(())
}

fn unavailable(error: sqlx::Error) -> ExposureError {
    ExposureError::Unavailable(Box::new(error))
}
