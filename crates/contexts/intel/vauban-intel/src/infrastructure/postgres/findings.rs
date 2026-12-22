//! The finding projection kept in PostgreSQL, replaced an artefact at a time.

use std::collections::{BTreeMap, HashMap};

use sqlx::{PgConnection, PgPool};

use super::PostgresAdvisoryResolution;
use crate::application::port::{
    AdvisoryReference, AffectedArtefacts, AffectedComponent, ArtefactFound, Findings,
    FindingsByAdvisory, FindingsRegister, FoundAdvisory, MatchingError, RegisterCursor,
    RegisterFilter, RegisterScope, RegisterTotal,
};
use crate::contract::{
    AdvisoryRecords, ArtefactFindings, FINDINGS_CHANGED, FINDINGS_MATCHED, FindingsChanged,
    FindingsCount, FindingsMatched, FindingsUnavailable, MatchedFactsVersions, NamedRecord,
    PublishedFinding,
};
use crate::domain::Finding;

pub struct PostgresFindings {
    pool: PgPool,
}

impl PostgresFindings {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Findings for PostgresFindings {
    async fn replace(
        &self,
        digest: &str,
        _: i64,
        findings: &[Finding],
    ) -> Result<(), MatchingError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 1))",
            digest
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let before = advisories_of(&mut transaction, digest).await?;
        let removed = sqlx::query_as!(
            Finding,
            "DELETE FROM finding WHERE artefact_digest = $1
             RETURNING artefact_digest, component_purl, path, feed, advisory_id, severity,
                       fixed_version",
            digest
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
        insert(&mut transaction, findings).await?;
        let after = advisories_of(&mut transaction, digest).await?;
        count_in(&mut transaction, &missing_from(&after, &before)).await?;
        count_out(&mut transaction, &missing_from(&before, &after)).await?;
        let changed = changed_artefacts(removed, findings);
        revise(&mut transaction, &changed).await?;
        publish(&mut transaction, &changed).await?;
        publish_matched(&mut transaction, &[digest.to_owned()]).await?;
        transaction.commit().await.map_err(unavailable)
    }
}

impl FindingsByAdvisory for PostgresFindings {
    async fn replace_advisories(
        &self,
        advisories: &[AdvisoryReference],
        findings: &[Finding],
    ) -> Result<Vec<String>, MatchingError> {
        let feeds: Vec<&str> = advisories.iter().map(|a| a.feed.as_str()).collect();
        let ids: Vec<&str> = advisories.iter().map(|a| a.id.as_str()).collect();
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let removed = sqlx::query_as!(
            Finding,
            "DELETE FROM finding
             USING unnest($1::text[], $2::text[]) AS changed (feed, id)
             WHERE finding.feed = changed.feed AND finding.advisory_id = changed.id
             RETURNING finding.artefact_digest, finding.component_purl, finding.path,
                       finding.feed, finding.advisory_id, finding.severity,
                       finding.fixed_version",
            &feeds as &[&str],
            &ids as &[&str],
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
        insert(&mut transaction, findings).await?;
        recount(&mut transaction, &feeds, &ids).await?;
        let changed = changed_artefacts(removed, findings);
        revise(&mut transaction, &changed).await?;
        publish(&mut transaction, &changed).await?;
        publish_matched(&mut transaction, &changed).await?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(changed)
    }
}

/// The artefacts whose findings differ between `removed` and `kept`, in digest order.
fn changed_artefacts(removed: Vec<Finding>, kept: &[Finding]) -> Vec<String> {
    let mut by_artefact: BTreeMap<String, (Vec<Finding>, Vec<Finding>)> = BTreeMap::new();
    for finding in removed {
        by_artefact
            .entry(finding.artefact_digest.clone())
            .or_default()
            .0
            .push(finding);
    }
    for finding in kept {
        by_artefact
            .entry(finding.artefact_digest.clone())
            .or_default()
            .1
            .push(finding.clone());
    }
    by_artefact
        .into_iter()
        .filter_map(|(digest, (mut before, mut after))| {
            before.sort();
            before.dedup();
            after.sort();
            after.dedup();
            (before != after).then_some(digest)
        })
        .collect()
}

/// Gives each artefact whose findings changed a fresh findings revision, so a verdict judged on
/// its findings before is not found again.
async fn revise(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    artefacts: &[String],
) -> Result<(), MatchingError> {
    sqlx::query!(
        "INSERT INTO findings_matched (artefact_digest, facts_version)
         SELECT artefact_digest, nextval('findings_revision')
           FROM unnest($1::text[]) AS changed (artefact_digest)
         ON CONFLICT (artefact_digest) DO UPDATE SET facts_version = EXCLUDED.facts_version",
        artefacts,
    )
    .execute(&mut **transaction)
    .await
    .map(|_| ())
    .map_err(|error| MatchingError::Unavailable(Box::new(error)))
}

/// Says these artefacts were matched again, so policy judges them where it is enforced.
async fn publish_matched(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    artefacts: &[String],
) -> Result<(), MatchingError> {
    if artefacts.is_empty() {
        return Ok(());
    }
    let matched = FindingsMatched {
        artefacts: artefacts.to_vec(),
    };
    vauban_outbox::enqueue(transaction, FINDINGS_MATCHED, &matched)
        .await
        .map_err(|error| MatchingError::Unavailable(Box::new(error)))
}

async fn publish(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    artefacts: &[String],
) -> Result<(), MatchingError> {
    if artefacts.is_empty() {
        return Ok(());
    }
    let changed = FindingsChanged {
        artefacts: artefacts.to_vec(),
    };
    vauban_outbox::enqueue(transaction, FINDINGS_CHANGED, &changed)
        .await
        .map_err(|error| MatchingError::Unavailable(Box::new(error)))
}

async fn insert(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    findings: &[Finding],
) -> Result<(), MatchingError> {
    for finding in findings {
        sqlx::query!(
            "INSERT INTO finding
                   (artefact_digest, component_purl, path, feed, advisory_id, severity,
                    fixed_version)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            finding.artefact_digest,
            finding.component_purl,
            finding.path,
            finding.feed,
            finding.advisory_id,
            finding.severity,
            finding.fixed_version,
        )
        .execute(&mut **transaction)
        .await
        .map_err(unavailable)?;
    }
    Ok(())
}

/// The advisories found in the artefact, in key order.
async fn advisories_of(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    digest: &str,
) -> Result<Vec<(String, String)>, MatchingError> {
    let rows = sqlx::query!(
        r#"SELECT DISTINCT feed, advisory_id FROM finding WHERE artefact_digest = $1
           ORDER BY feed, advisory_id"#,
        digest,
    )
    .fetch_all(&mut **transaction)
    .await
    .map_err(unavailable)?;
    Ok(rows
        .into_iter()
        .map(|row| (row.feed, row.advisory_id))
        .collect())
}

/// The advisories of `these` not in `those`, in key order.
fn missing_from(these: &[(String, String)], those: &[(String, String)]) -> Vec<(String, String)> {
    these
        .iter()
        .filter(|advisory| !those.contains(advisory))
        .cloned()
        .collect()
}

/// One more artefact for each of `advisories`, taken in key order.
async fn count_in(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    advisories: &[(String, String)],
) -> Result<(), MatchingError> {
    let (feeds, ids): (Vec<String>, Vec<String>) = advisories.iter().cloned().unzip();
    sqlx::query!(
        "INSERT INTO advisory_summary (feed, advisory_id, affected)
         SELECT feed, id, 1 FROM unnest($1::text[], $2::text[]) AS gained (feed, id)
         ORDER BY feed, id
         ON CONFLICT (feed, advisory_id)
         DO UPDATE SET affected = advisory_summary.affected + 1",
        &feeds,
        &ids,
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// One artefact fewer for each of `advisories`, none left once it reaches no artefact; their rows
/// are locked in key order first.
async fn count_out(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    advisories: &[(String, String)],
) -> Result<(), MatchingError> {
    if advisories.is_empty() {
        return Ok(());
    }
    let (feeds, ids): (Vec<String>, Vec<String>) = advisories.iter().cloned().unzip();
    sqlx::query!(
        "SELECT 1 AS locked FROM advisory_summary AS summary
         JOIN unnest($1::text[], $2::text[]) AS lost (feed, id)
           ON summary.feed = lost.feed AND summary.advisory_id = lost.id
         ORDER BY summary.feed, summary.advisory_id
         FOR UPDATE OF summary",
        &feeds,
        &ids,
    )
    .fetch_all(&mut **transaction)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "DELETE FROM advisory_summary AS summary
         USING unnest($1::text[], $2::text[]) AS lost (feed, id)
         WHERE summary.feed = lost.feed AND summary.advisory_id = lost.id
           AND summary.affected = 1",
        &feeds,
        &ids,
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "UPDATE advisory_summary AS summary SET affected = summary.affected - 1
         FROM unnest($1::text[], $2::text[]) AS lost (feed, id)
         WHERE summary.feed = lost.feed AND summary.advisory_id = lost.id",
        &feeds,
        &ids,
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Counts afresh the artefacts each of the advisories is found in.
async fn recount(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    feeds: &[&str],
    ids: &[&str],
) -> Result<(), MatchingError> {
    sqlx::query!(
        "DELETE FROM advisory_summary AS summary
         USING unnest($1::text[], $2::text[]) AS changed (feed, id)
         WHERE summary.feed = changed.feed AND summary.advisory_id = changed.id",
        feeds as &[&str],
        ids as &[&str],
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO advisory_summary (feed, advisory_id, affected)
         SELECT finding.feed, finding.advisory_id, count(DISTINCT finding.artefact_digest)
         FROM finding
         JOIN unnest($1::text[], $2::text[]) AS changed (feed, id)
           ON finding.feed = changed.feed AND finding.advisory_id = changed.id
         GROUP BY finding.feed, finding.advisory_id",
        feeds as &[&str],
        ids as &[&str],
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

fn unavailable(error: sqlx::Error) -> MatchingError {
    MatchingError::Unavailable(Box::new(error))
}

impl ArtefactFindings for PostgresFindings {
    async fn of(&self, digest: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        sqlx::query_as!(
            PublishedFinding,
            r#"SELECT advisory_id AS advisory, feed, component_purl AS component, path,
                      severity, fixed_version
               FROM finding WHERE artefact_digest = $1
               ORDER BY component_purl, path, feed, advisory_id"#,
            digest,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))
    }

    async fn of_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable> {
        let rows = sqlx::query!(
            r#"SELECT artefact_digest, advisory_id AS advisory, feed, component_purl AS component,
                      path, severity, fixed_version
               FROM finding WHERE artefact_digest = ANY($1)
               ORDER BY artefact_digest, component_purl, path, feed, advisory_id"#,
            digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        let mut findings: HashMap<String, Vec<PublishedFinding>> = HashMap::new();
        for row in rows {
            findings
                .entry(row.artefact_digest)
                .or_default()
                .push(PublishedFinding {
                    advisory: row.advisory,
                    feed: row.feed,
                    component: row.component,
                    path: row.path,
                    severity: row.severity,
                    fixed_version: row.fixed_version,
                });
        }
        Ok(findings)
    }
}

impl FindingsCount for PostgresFindings {
    async fn advisories_found(&self) -> Result<u64, FindingsUnavailable> {
        let found = sqlx::query_scalar!(r#"SELECT count(*) AS "found!" FROM advisory_summary"#)
            .fetch_one(&self.pool)
            .await
            .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        Ok(u64::try_from(found).unwrap_or(0))
    }
}

impl FindingsRegister for PostgresFindings {
    async fn page(
        &self,
        scope: &RegisterScope,
        filter: &RegisterFilter,
        after: Option<&RegisterCursor>,
        limit: usize,
    ) -> Result<Vec<FoundAdvisory>, FindingsUnavailable> {
        let mut transaction = planned_for_its_parameters(&self.pool).await?;
        let reached = match scope {
            RegisterScope::Install => {
                reached_in_install(&mut transaction, filter, after, limit).await?
            }
            RegisterScope::Authorities(authorities) => {
                reached_under(&mut transaction, authorities, filter, after, limit).await?
            }
        };
        let mut found = Vec::with_capacity(reached.len());
        for reached in reached {
            found.push(described(&mut transaction, reached).await?);
        }
        transaction.commit().await.map_err(findings_unavailable)?;
        Ok(found)
    }

    async fn severities(&self) -> Result<Vec<String>, FindingsUnavailable> {
        sqlx::query_scalar!(
            r#"WITH RECURSIVE stated AS (
                   (SELECT severity FROM finding WHERE severity IS NOT NULL
                     ORDER BY severity LIMIT 1)
                   UNION ALL
                   SELECT (SELECT severity FROM finding WHERE severity > stated.severity
                            ORDER BY severity LIMIT 1)
                     FROM stated WHERE stated.severity IS NOT NULL)
               SELECT severity AS "severity!" FROM stated WHERE severity IS NOT NULL"#,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(findings_unavailable)
    }

    async fn total(
        &self,
        scope: &RegisterScope,
        filter: &RegisterFilter,
    ) -> Result<RegisterTotal, FindingsUnavailable> {
        let mut transaction = planned_for_its_parameters(&self.pool).await?;
        let advisories = advisories_passing(&mut transaction, scope, filter).await?;
        let holdings = holdings_reached(&mut transaction, scope, filter).await?;
        transaction.commit().await.map_err(findings_unavailable)?;
        Ok(RegisterTotal {
            advisories: u64::try_from(advisories).unwrap_or(0),
            holdings: u64::try_from(holdings).unwrap_or(0),
        })
    }

    async fn affected(
        &self,
        feed: &str,
        advisory: &str,
    ) -> Result<Vec<AffectedComponent>, FindingsUnavailable> {
        sqlx::query_as!(
            AffectedComponent,
            r#"SELECT DISTINCT artefact_digest AS digest, component_purl AS component
               FROM finding WHERE feed = $1 AND advisory_id = $2
               ORDER BY artefact_digest, component_purl"#,
            feed,
            advisory,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(findings_unavailable)
    }
}

impl AffectedArtefacts for PostgresFindings {
    async fn affected(
        &self,
        advisories: &[AdvisoryReference],
    ) -> Result<Vec<ArtefactFound>, FindingsUnavailable> {
        let (feeds, ids): (Vec<&str>, Vec<&str>) = advisories
            .iter()
            .map(|advisory| (advisory.feed.as_str(), advisory.id.as_str()))
            .unzip();
        let rows = sqlx::query!(
            "SELECT DISTINCT f.artefact_digest, f.feed, f.advisory_id
               FROM finding f
               JOIN unnest($1::text[], $2::text[]) AS asked (feed, advisory_id)
                 ON (f.feed, f.advisory_id) = (asked.feed, asked.advisory_id)
              ORDER BY f.artefact_digest, f.feed, f.advisory_id",
            &feeds as &[&str],
            &ids as &[&str],
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        let mut found: Vec<ArtefactFound> = Vec::new();
        for row in rows {
            let advisory = AdvisoryReference {
                feed: row.feed,
                id: row.advisory_id,
            };
            match found.last_mut() {
                Some(artefact) if artefact.digest == row.artefact_digest => {
                    artefact.advisories.push(advisory);
                }
                _ => found.push(ArtefactFound {
                    digest: row.artefact_digest,
                    advisories: vec![advisory],
                }),
            }
        }
        Ok(found)
    }
}

impl MatchedFactsVersions for PostgresFindings {
    async fn matched_facts_versions(
        &self,
        digests: &[String],
    ) -> Result<Vec<i64>, FindingsUnavailable> {
        let matched: std::collections::HashMap<String, i64> = sqlx::query!(
            "SELECT artefact_digest, facts_version FROM findings_matched
             WHERE artefact_digest = ANY($1)",
            digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))?
        .into_iter()
        .map(|row| (row.artefact_digest, row.facts_version))
        .collect();
        Ok(digests
            .iter()
            .map(|digest| matched.get(digest).copied().unwrap_or(0))
            .collect())
    }
}

impl AdvisoryRecords for PostgresFindings {
    async fn named(&self, id: &str) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        PostgresAdvisoryResolution::new(self.pool.clone())
            .named(id)
            .await
    }
}

fn findings_unavailable(error: sqlx::Error) -> FindingsUnavailable {
    FindingsUnavailable(Box::new(error))
}

/// The holdings and released holdings an advisory reaches.
struct Reached {
    feed: String,
    advisory_id: String,
    affected: i64,
    released: i64,
}

/// Where a page of the register starts, as its columns hold it.
fn cursor_columns(after: Option<&RegisterCursor>) -> (Option<i64>, Option<i64>, &str, &str) {
    let column = |count: u64| i64::try_from(count).unwrap_or(i64::MAX);
    (
        after.map(|cursor| column(cursor.released)),
        after.map(|cursor| column(cursor.affected)),
        after.map_or("", |cursor| cursor.feed.as_str()),
        after.map_or("", |cursor| cursor.advisory.as_str()),
    )
}

async fn reached_in_install(
    connection: &mut PgConnection,
    filter: &RegisterFilter,
    after: Option<&RegisterCursor>,
    limit: usize,
) -> Result<Vec<Reached>, FindingsUnavailable> {
    let (released, affected, feed, advisory) = cursor_columns(after);
    sqlx::query_as!(
        Reached,
        r#"SELECT feed, advisory_id, affected, released
             FROM advisory_exposure_total AS reached
            WHERE ($1::bigint IS NULL
               OR (released, affected) < ($1, $2)
               OR ((released, affected) = ($1, $2) AND (feed, advisory_id) > ($3, $4)))
              AND ($6::text IS NULL OR EXISTS (
                  SELECT 1 FROM finding
                   WHERE feed = reached.feed AND advisory_id = reached.advisory_id
                     AND severity = $6))
              AND ($7::boolean IS NULL OR $7 = EXISTS (
                  SELECT 1 FROM finding
                   WHERE feed = reached.feed AND advisory_id = reached.advisory_id
                     AND fixed_version IS NOT NULL))
              AND (NOT $8::boolean OR released > 0)
            ORDER BY released DESC, affected DESC, feed, advisory_id
            LIMIT $5"#,
        released,
        affected,
        feed,
        advisory,
        i64::try_from(limit).unwrap_or(i64::MAX),
        filter.severity.as_deref(),
        filter.is_fix_available,
        filter.is_released_only,
    )
    .fetch_all(connection)
    .await
    .map_err(findings_unavailable)
}

async fn reached_under(
    connection: &mut PgConnection,
    authorities: &[uuid::Uuid],
    filter: &RegisterFilter,
    after: Option<&RegisterCursor>,
    limit: usize,
) -> Result<Vec<Reached>, FindingsUnavailable> {
    let (released, affected, feed, advisory) = cursor_columns(after);
    sqlx::query_as!(
        Reached,
        r#"SELECT feed, advisory_id, affected AS "affected!", released AS "released!"
             FROM (SELECT feed, advisory_id, sum(affected)::bigint AS affected,
                          sum(released)::bigint AS released
                     FROM advisory_exposure
                    WHERE authority = ANY($1)
                    GROUP BY feed, advisory_id) AS reached
            WHERE ($2::bigint IS NULL
               OR (released, affected) < ($2, $3)
               OR ((released, affected) = ($2, $3) AND (feed, advisory_id) > ($4, $5)))
              AND ($7::text IS NULL OR EXISTS (
                  SELECT 1 FROM finding
                   WHERE feed = reached.feed AND advisory_id = reached.advisory_id
                     AND severity = $7))
              AND ($8::boolean IS NULL OR $8 = EXISTS (
                  SELECT 1 FROM finding
                   WHERE feed = reached.feed AND advisory_id = reached.advisory_id
                     AND fixed_version IS NOT NULL))
              AND (NOT $9::boolean OR released > 0)
            ORDER BY released DESC, affected DESC, feed, advisory_id
            LIMIT $6"#,
        authorities,
        released,
        affected,
        feed,
        advisory,
        i64::try_from(limit).unwrap_or(i64::MAX),
        filter.severity.as_deref(),
        filter.is_fix_available,
        filter.is_released_only,
    )
    .fetch_all(connection)
    .await
    .map_err(findings_unavailable)
}

/// The authorities a scope is confined to; none when it is the install.
fn authorities_of(scope: &RegisterScope) -> Option<&[uuid::Uuid]> {
    match scope {
        RegisterScope::Install => None,
        RegisterScope::Authorities(authorities) => Some(authorities),
    }
}

/// A transaction whose every statement is planned for the parameters it is given, and run without
/// compiling it, which takes longer than reading a page.
async fn planned_for_its_parameters(
    pool: &PgPool,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, FindingsUnavailable> {
    let mut transaction = pool.begin().await.map_err(findings_unavailable)?;
    sqlx::query!("SET LOCAL plan_cache_mode = force_custom_plan")
        .execute(&mut *transaction)
        .await
        .map_err(findings_unavailable)?;
    sqlx::query!("SET LOCAL jit = off")
        .execute(&mut *transaction)
        .await
        .map_err(findings_unavailable)?;
    Ok(transaction)
}

async fn advisories_passing(
    connection: &mut PgConnection,
    scope: &RegisterScope,
    filter: &RegisterFilter,
) -> Result<i64, FindingsUnavailable> {
    sqlx::query_scalar!(
        r#"SELECT count(*) AS "advisories!"
             FROM (SELECT feed, advisory_id, released FROM advisory_exposure_total
                    WHERE $1::uuid[] IS NULL
                    UNION ALL
                   SELECT feed, advisory_id, sum(released)::bigint FROM advisory_exposure
                    WHERE authority = ANY($1) GROUP BY feed, advisory_id) AS reached
            WHERE ($2::text IS NULL OR EXISTS (
                  SELECT 1 FROM finding
                   WHERE feed = reached.feed AND advisory_id = reached.advisory_id
                     AND severity = $2))
              AND ($3::boolean IS NULL OR $3 = EXISTS (
                  SELECT 1 FROM finding
                   WHERE feed = reached.feed AND advisory_id = reached.advisory_id
                     AND fixed_version IS NOT NULL))
              AND (NOT $4::boolean OR released > 0)"#,
        authorities_of(scope),
        filter.severity.as_deref(),
        filter.is_fix_available,
        filter.is_released_only,
    )
    .fetch_one(connection)
    .await
    .map_err(findings_unavailable)
}

/// The holdings an advisory passing `filter` reaches, each once. Every advisory found in a released
/// holding reaches it, so reading only those reaching one counts the released holdings.
async fn holdings_reached(
    connection: &mut PgConnection,
    scope: &RegisterScope,
    filter: &RegisterFilter,
) -> Result<i64, FindingsUnavailable> {
    sqlx::query_scalar!(
        r#"WITH fixed AS MATERIALIZED (
               SELECT DISTINCT feed, advisory_id FROM finding
                WHERE $3::boolean IS NOT NULL AND fixed_version IS NOT NULL)
           SELECT coalesce(sum(CASE WHEN $4::boolean THEN held.released_holdings
                                    ELSE held.holdings END), 0)::bigint AS "holdings!"
             FROM held_digest AS held
            WHERE ($1::uuid[] IS NULL OR held.authority = ANY($1))
              AND EXISTS (
                  SELECT 1 FROM finding
                   WHERE finding.artefact_digest = held.digest
                     AND ($2::text IS NULL OR finding.severity = $2)
                     AND ($3 IS NULL OR $3 = ((finding.feed, finding.advisory_id) IN (
                         SELECT feed, advisory_id FROM fixed))))"#,
        authorities_of(scope),
        filter.severity.as_deref(),
        filter.is_fix_available,
        filter.is_released_only,
    )
    .fetch_one(connection)
    .await
    .map_err(findings_unavailable)
}

/// The advisory reached, with its severity and whether a fix is published.
async fn described(
    connection: &mut PgConnection,
    reached: Reached,
) -> Result<FoundAdvisory, FindingsUnavailable> {
    let description = sqlx::query!(
        r#"SELECT (SELECT severity FROM finding
                    WHERE feed = $1 AND advisory_id = $2 AND severity IS NOT NULL
                    LIMIT 1) AS severity,
                  EXISTS (SELECT 1 FROM finding
                           WHERE feed = $1 AND advisory_id = $2
                             AND fixed_version IS NOT NULL) AS "is_fix_available!""#,
        reached.feed,
        reached.advisory_id,
    )
    .fetch_one(connection)
    .await
    .map_err(findings_unavailable)?;
    Ok(FoundAdvisory {
        feed: reached.feed,
        advisory: reached.advisory_id,
        severity: description.severity,
        is_fix_available: description.is_fix_available,
        affected: u64::try_from(reached.affected).unwrap_or(0),
        released: u64::try_from(reached.released).unwrap_or(0),
    })
}
