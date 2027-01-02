//! The waiver register kept in PostgreSQL, one waiver-set version per change.

use sqlx::{PgExecutor, PgPool, Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity_contract::PrincipalId;
use vauban_policy_contract::{
    ChangedInput, VERDICT_INPUTS_CHANGED, VerdictInputsChanged, WAIVER_EXPIRY_REACHED,
    WaiverExpiryReached,
};

use crate::application::expiring_waivers;
use crate::application::port::{
    WaiverCounts, WaiverListing, WaiverPlace, WaiverRegister, WaiverSet, Waivers, WaiversError,
};
use crate::contract::{ExpiringWaivers, PolicyStateUnavailable};
use crate::domain::{RegisteredWaiver, Waiver, WaiverEnd, WaiverScope};

pub struct PostgresWaivers {
    pool: PgPool,
}

impl PostgresWaivers {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl WaiverSet for PostgresWaivers {
    async fn renew(&self) -> Result<i64, WaiversError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let version = next_version(&mut transaction).await?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(version)
    }
}

struct WaiverRow {
    id: Uuid,
    advisory: String,
    records: Option<Vec<String>>,
    covers_upstream: bool,
    scope: String,
    artefact: Option<String>,
    repository: Option<String>,
    component: Option<String>,
    authority: Uuid,
    justification: String,
    granted_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

impl Waivers for PostgresWaivers {
    async fn current_version(&self) -> Result<i64, WaiversError> {
        version_in(&self.pool).await
    }

    async fn keep(&self, waiver: &Waiver, granted_by: PrincipalId) -> Result<i64, WaiversError> {
        let (scope, artefact, repository, component) = columns(&waiver.scope);
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!(
            "INSERT INTO waiver
               (id, advisory, records, covers_upstream, scope, artefact, repository, component,
                authority, justification, granted_by, granted_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
            waiver.id,
            waiver.advisory,
            &waiver.records,
            waiver.covers_upstream,
            scope,
            artefact,
            repository,
            component,
            waiver.authority,
            waiver.justification,
            granted_by.as_uuid(),
            waiver.granted_at,
            waiver.expires_at,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        vauban_outbox::enqueue_at(
            &mut transaction,
            WAIVER_EXPIRY_REACHED,
            &WaiverExpiryReached { waiver: waiver.id },
            waiver.expires_at,
        )
        .await
        .map_err(|error| WaiversError::Unavailable(Box::new(error)))?;
        let version = next_version(&mut transaction).await?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(version)
    }

    async fn revoke(
        &self,
        waiver: Uuid,
        revoked_by: PrincipalId,
        at: OffsetDateTime,
    ) -> Result<i64, WaiversError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let revoked = sqlx::query!(
            "UPDATE waiver SET revoked_by = $2, revoked_at = $3
             WHERE id = $1 AND revoked_at IS NULL AND lapsed_at IS NULL",
            waiver,
            revoked_by.as_uuid(),
            at,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if revoked.rows_affected() == 0 {
            return Err(WaiversError::NotLive);
        }
        let version = next_version(&mut transaction).await?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(version)
    }

    async fn current(&self, now: OffsetDateTime) -> Result<(i64, Vec<Waiver>), WaiversError> {
        let mut snapshot = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *snapshot)
            .await
            .map_err(unavailable)?;
        let version = version_in(&mut *snapshot).await?;
        let live = live_in(&mut *snapshot, now).await?;
        snapshot.commit().await.map_err(unavailable)?;
        Ok((version, live))
    }

    async fn live(&self, now: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        live_in(&self.pool, now).await
    }

    async fn lapse(&self, now: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let rows = sqlx::query_as!(
            WaiverRow,
            "UPDATE waiver SET lapsed_at = $1
             WHERE revoked_at IS NULL AND lapsed_at IS NULL AND expires_at <= $1
             RETURNING id, advisory, records, covers_upstream, scope, artefact, repository, component, authority, justification,
                       granted_at, expires_at",
            now,
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if !rows.is_empty() {
            next_version(&mut transaction).await?;
        }
        transaction.commit().await.map_err(unavailable)?;
        rows.into_iter().map(waiver_of).collect()
    }

    async fn expiring_within(
        &self,
        now: OffsetDateTime,
        window: Duration,
    ) -> Result<Vec<Waiver>, WaiversError> {
        let horizon = now + window;
        let rows = sqlx::query_as!(
            WaiverRow,
            "SELECT id, advisory, records, covers_upstream, scope, artefact, repository, component, authority, justification,
                    granted_at, expires_at
             FROM waiver
             WHERE revoked_at IS NULL AND lapsed_at IS NULL
               AND expires_at > $1 AND expires_at <= $2
             ORDER BY expires_at, id",
            now,
            horizon,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter().map(waiver_of).collect()
    }
}

impl WaiverRegister for PostgresWaivers {
    async fn authorities(&self) -> Result<Vec<Uuid>, WaiversError> {
        sqlx::query_scalar!("SELECT DISTINCT authority FROM waiver")
            .fetch_all(&self.pool)
            .await
            .map_err(unavailable)
    }

    async fn page(
        &self,
        authorities: &[Uuid],
        listing: WaiverListing,
        now: OffsetDateTime,
        after: Option<WaiverPlace>,
        limit: i64,
    ) -> Result<Vec<RegisteredWaiver>, WaiversError> {
        let (at, id) = (after.map(|place| place.at), after.map(|place| place.id));
        let rows = match listing {
            WaiverListing::InForce => {
                sqlx::query_as!(
                    RegisteredRow,
                    "SELECT id, advisory, records, covers_upstream, scope, artefact, repository, component, authority, justification,
                    granted_at, expires_at, revoked_at, lapsed_at
             FROM waiver
             WHERE authority = ANY($1)
               AND revoked_at IS NULL AND lapsed_at IS NULL AND expires_at > $2
               AND ($3::timestamptz IS NULL OR (expires_at, id) > ($3, $4::uuid))
             ORDER BY expires_at, id
             LIMIT $5",
                    authorities,
                    now,
                    at,
                    id,
                    limit,
                )
                .fetch_all(&self.pool)
                .await
            }
            WaiverListing::Ended => {
                sqlx::query_as!(
                    RegisteredRow,
                    "SELECT id, advisory, records, covers_upstream, scope, artefact, repository, component, authority, justification,
                    granted_at, expires_at, revoked_at, lapsed_at
             FROM waiver
             WHERE authority = ANY($1)
               AND (revoked_at IS NOT NULL OR lapsed_at IS NOT NULL OR expires_at <= $2)
               AND ($3::timestamptz IS NULL
                    OR (coalesce(revoked_at, lapsed_at, expires_at), id) < ($3, $4::uuid))
             ORDER BY coalesce(revoked_at, lapsed_at, expires_at) DESC, id DESC
             LIMIT $5",
                    authorities,
                    now,
                    at,
                    id,
                    limit,
                )
                .fetch_all(&self.pool)
                .await
            }
        }
        .map_err(unavailable)?;
        rows.into_iter().map(registered_of).collect()
    }

    async fn counts(
        &self,
        authorities: &[Uuid],
        now: OffsetDateTime,
    ) -> Result<WaiverCounts, WaiversError> {
        sqlx::query_as!(
            WaiverCounts,
            r#"SELECT count(*) FILTER (WHERE is_in_force) AS "in_force!",
                      count(*) FILTER (WHERE NOT is_in_force) AS "ended!"
             FROM (SELECT revoked_at IS NULL AND lapsed_at IS NULL AND expires_at > $2 AS is_in_force
                   FROM waiver WHERE authority = ANY($1)) AS kept"#,
            authorities,
            now,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn registered(&self, id: Uuid) -> Result<Option<RegisteredWaiver>, WaiversError> {
        let row = sqlx::query_as!(
            RegisteredRow,
            "SELECT id, advisory, records, covers_upstream, scope, artefact, repository, component, authority, justification,
                    granted_at, expires_at, revoked_at, lapsed_at
             FROM waiver
             WHERE id = $1",
            id,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        row.map(registered_of).transpose()
    }
}

struct RegisteredRow {
    id: Uuid,
    advisory: String,
    records: Option<Vec<String>>,
    covers_upstream: bool,
    scope: String,
    artefact: Option<String>,
    repository: Option<String>,
    component: Option<String>,
    authority: Uuid,
    justification: String,
    granted_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    revoked_at: Option<OffsetDateTime>,
    lapsed_at: Option<OffsetDateTime>,
}

fn registered_of(row: RegisteredRow) -> Result<RegisteredWaiver, WaiversError> {
    let ended = match (row.revoked_at, row.lapsed_at) {
        (Some(at), _) => Some(WaiverEnd::Revoked { at }),
        (None, Some(at)) => Some(WaiverEnd::Lapsed { at }),
        (None, None) => None,
    };
    let waiver = waiver_of(WaiverRow {
        id: row.id,
        advisory: row.advisory,
        records: row.records,
        covers_upstream: row.covers_upstream,
        scope: row.scope,
        artefact: row.artefact,
        repository: row.repository,
        component: row.component,
        authority: row.authority,
        justification: row.justification,
        granted_at: row.granted_at,
        expires_at: row.expires_at,
    })?;
    Ok(RegisteredWaiver { waiver, ended })
}

async fn version_in(executor: impl PgExecutor<'_>) -> Result<i64, WaiversError> {
    sqlx::query_scalar!(r#"SELECT coalesce(max(version), 0) AS "version!" FROM waiver_set"#)
        .fetch_one(executor)
        .await
        .map_err(unavailable)
}

async fn live_in(
    executor: impl PgExecutor<'_>,
    now: OffsetDateTime,
) -> Result<Vec<Waiver>, WaiversError> {
    let rows = sqlx::query_as!(
        WaiverRow,
        "SELECT id, advisory, records, covers_upstream, scope, artefact, repository, component, authority,
                justification, granted_at, expires_at
         FROM waiver
         WHERE revoked_at IS NULL AND lapsed_at IS NULL AND expires_at > $1
         ORDER BY expires_at, id",
        now,
    )
    .fetch_all(executor)
    .await
    .map_err(unavailable)?;
    rows.into_iter().map(waiver_of).collect()
}

/// Changes to the register take turns, so each takes the next version.
async fn next_version(transaction: &mut Transaction<'_, Postgres>) -> Result<i64, WaiversError> {
    sqlx::query!("LOCK TABLE waiver_set IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut **transaction)
        .await
        .map_err(unavailable)?;
    let version = sqlx::query_scalar!(
        "INSERT INTO waiver_set (version)
         SELECT coalesce(max(version), 0) + 1 FROM waiver_set
         RETURNING version"
    )
    .fetch_one(&mut **transaction)
    .await
    .map_err(unavailable)?;
    vauban_outbox::enqueue(
        transaction,
        VERDICT_INPUTS_CHANGED,
        &VerdictInputsChanged {
            input: ChangedInput::WaiverSet,
            version,
            after: None,
        },
    )
    .await
    .map_err(|error| WaiversError::Unavailable(Box::new(error)))?;
    Ok(version)
}

fn columns(scope: &WaiverScope) -> (&'static str, Option<&str>, Option<&str>, Option<&str>) {
    match scope {
        WaiverScope::Finding {
            artefact,
            component,
        } => ("finding", Some(artefact), None, Some(component)),
        WaiverScope::Artefact { artefact } => ("artefact", Some(artefact), None, None),
        WaiverScope::Repository { repository } => ("repository", None, Some(repository), None),
        WaiverScope::Component { component } => ("component", None, None, Some(component)),
    }
}

fn waiver_of(row: WaiverRow) -> Result<Waiver, WaiversError> {
    let scope = match (
        row.scope.as_str(),
        row.artefact,
        row.repository,
        row.component,
    ) {
        ("finding", Some(artefact), None, Some(component)) => WaiverScope::Finding {
            artefact,
            component,
        },
        ("artefact", Some(artefact), None, None) => WaiverScope::Artefact { artefact },
        ("repository", None, Some(repository), None) => WaiverScope::Repository { repository },
        ("component", None, None, Some(component)) => WaiverScope::Component { component },
        _ => {
            return Err(WaiversError::Unavailable(
                "a waiver of no known scope".into(),
            ));
        }
    };
    Ok(Waiver {
        id: row.id,
        records: row.records.unwrap_or_else(|| vec![row.advisory.clone()]),
        covers_upstream: row.covers_upstream,
        advisory: row.advisory,
        scope,
        authority: row.authority,
        justification: row.justification,
        granted_at: row.granted_at,
        expires_at: row.expires_at,
    })
}

fn unavailable(error: sqlx::Error) -> WaiversError {
    WaiversError::Unavailable(Box::new(error))
}

impl ExpiringWaivers for PostgresWaivers {
    async fn waivers_expiring(&self, now: OffsetDateTime) -> Result<u64, PolicyStateUnavailable> {
        let expiring = expiring_waivers(self, now)
            .await
            .map_err(|error| PolicyStateUnavailable(Box::new(error)))?;
        Ok(u64::try_from(expiring.len()).unwrap_or(u64::MAX))
    }
}
