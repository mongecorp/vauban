//! The finding projection kept in PostgreSQL, replaced an artefact at a time.

use std::collections::{BTreeMap, HashMap};

use sqlx::{PgConnection, PgPool};

use vauban_composition::contract::COMPONENTS_EXTRACTED;
use vauban_outbox::Settlement;

use super::findings_rebuilds::csv;
use super::{
    PostgresAdvisoryResolution, authorities_of, findings_unavailable, is_scored,
    planned_for_its_parameters, scoring_kept,
};
use crate::application::port::{
    AdvisoryReference, AffectedArtefacts, AffectedComponent, AffectedVersion, ArtefactFound,
    Findings, FindingsByAdvisory, FindingsRegister, FoundAdvisory, MatchingError, RegisterCursor,
    RegisterFilter, RegisterScope, RegisterTotal,
};
use crate::contract::{
    AdvisoryRecords, ArtefactFindings, BaseScore, FINDINGS_CHANGED, FINDINGS_MATCHED,
    FindingsChanged, FindingsCount, FindingsMatched, FindingsUnavailable, MatchedFactsVersions,
    Matching, NamedRecord, PublishedFinding, Scoring,
};
use crate::domain::{AliasedFinding, Finding, each_vulnerability_once};
use crate::infrastructure::components_extracted::INTEL;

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
        let removed = sqlx::query!(
            "DELETE FROM finding WHERE artefact_digest = $1
             RETURNING artefact_digest, component_purl, path, feed, advisory_id, severity, is_scored,
                       score, fixed_version, is_version_compared",
            digest
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?
        .into_iter()
        .map(|row| Finding {
            artefact_digest: row.artefact_digest,
            component_purl: row.component_purl,
            path: row.path,
            feed: row.feed,
            advisory_id: row.advisory_id,
            severity: row.severity,
            scoring: scoring_kept(row.is_scored, row.score),
            fixed_version: row.fixed_version,
            is_version_compared: row.is_version_compared,
        })
        .collect();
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
        let (feeds, ids) = keys(advisories);
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        set_aside(&mut transaction, &feeds, &ids).await?;
        insert(&mut transaction, findings).await?;
        let changed = settled(&mut transaction, &feeds, &ids).await?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(changed)
    }

    async fn replace_affected(
        &self,
        advisories: &[AdvisoryReference],
        affected: &[AffectedVersion],
    ) -> Result<Vec<String>, MatchingError> {
        let (feeds, ids) = keys(advisories);
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        set_aside(&mut transaction, &feeds, &ids).await?;
        fan_out(&mut transaction, affected).await?;
        let changed = settled(&mut transaction, &feeds, &ids).await?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(changed)
    }
}

fn keys(advisories: &[AdvisoryReference]) -> (Vec<&str>, Vec<&str>) {
    advisories
        .iter()
        .map(|advisory| (advisory.feed.as_str(), advisory.id.as_str()))
        .unzip()
}

/// Moves the findings of the advisories named aside, for `settled` to compare the new ones with.
async fn set_aside(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    feeds: &[&str],
    ids: &[&str],
) -> Result<(), MatchingError> {
    sqlx::raw_sql("CREATE TEMPORARY TABLE replaced_finding (LIKE finding) ON COMMIT DROP")
        .execute(&mut **transaction)
        .await
        .map_err(unavailable)?;
    sqlx::query(
        "WITH replaced AS (
           DELETE FROM finding
           USING unnest($1::text[], $2::text[]) AS changed (feed, id)
           WHERE finding.feed = changed.feed AND finding.advisory_id = changed.id
           RETURNING finding.*
         )
         INSERT INTO replaced_finding SELECT * FROM replaced",
    )
    .bind(feeds)
    .bind(ids)
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// A finding for every occurrence of each affected component version, expanded where the
/// occurrences are kept.
async fn fan_out(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    affected: &[AffectedVersion],
) -> Result<(), MatchingError> {
    if affected.is_empty() {
        return Ok(());
    }
    sqlx::raw_sql(
        "CREATE TEMPORARY TABLE affected_version (
             component     bigint NOT NULL,
             feed          text   NOT NULL,
             advisory_id   text   NOT NULL,
             severity      text,
             is_scored     boolean NOT NULL,
             score         double precision,
             fixed_version text,
             is_version_compared boolean NOT NULL
         ) ON COMMIT DROP",
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    let mut copy = transaction
        .copy_in_raw(
            "COPY affected_version (component, feed, advisory_id, severity, is_scored, score,
                                    fixed_version, is_version_compared)
             FROM STDIN (FORMAT csv)",
        )
        .await
        .map_err(unavailable)?;
    copy.send(csv(affected).into_bytes())
        .await
        .map_err(unavailable)?;
    copy.finish().await.map_err(unavailable)?;
    sqlx::query(
        "INSERT INTO finding (artefact_digest, component_purl, path, feed, advisory_id, severity,
                              is_scored, score, fixed_version, is_version_compared)
         SELECT occurrence.artefact_digest, occurrence.purl, occurrence.path, affected.feed,
                affected.advisory_id, affected.severity, affected.is_scored, affected.score,
                affected.fixed_version, affected.is_version_compared
           FROM affected_version AS affected
           JOIN artefact_occurrence AS occurrence ON occurrence.component_id = affected.component",
    )
    .execute(&mut **transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Recounts the advisories named and announces the artefacts whose findings differ from those set
/// aside, answering them in digest order. A RustSec advisory's aliases and kind decide what is
/// published of its finding and are not kept with it, so one that changed counts as differing.
async fn settled(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    feeds: &[&str],
    ids: &[&str],
) -> Result<Vec<String>, MatchingError> {
    recount(transaction, feeds, ids).await?;
    let changed: Vec<String> = sqlx::query_scalar(
        "WITH current AS (
           SELECT finding.artefact_digest, finding.component_purl, finding.path, finding.feed,
                  finding.advisory_id, finding.severity, finding.is_scored, finding.score,
                  finding.fixed_version, finding.is_version_compared
             FROM finding
             JOIN unnest($1::text[], $2::text[]) AS changed (feed, id)
               ON finding.feed = changed.feed AND finding.advisory_id = changed.id
         ), replaced AS (
           SELECT artefact_digest, component_purl, path, feed, advisory_id, severity, is_scored,
                  score, fixed_version, is_version_compared
             FROM replaced_finding
         )
         SELECT DISTINCT artefact_digest
           FROM ((SELECT * FROM current EXCEPT SELECT * FROM replaced)
                 UNION ALL
                 (SELECT * FROM replaced EXCEPT SELECT * FROM current)
                 UNION ALL
                 (SELECT * FROM current WHERE advisory_id LIKE 'RUSTSEC-%')) AS differing
          ORDER BY artefact_digest",
    )
    .bind(feeds)
    .bind(ids)
    .fetch_all(&mut **transaction)
    .await
    .map_err(unavailable)?;
    revise(transaction, &changed).await?;
    publish(transaction, &changed).await?;
    publish_matched(transaction, &changed).await?;
    Ok(changed)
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
                    is_scored, score, fixed_version, is_version_compared)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            finding.artefact_digest,
            finding.component_purl,
            finding.path,
            finding.feed,
            finding.advisory_id,
            finding.severity,
            is_scored(finding.scoring),
            finding.scoring.stated().map(BaseScore::value),
            finding.fixed_version,
            finding.is_version_compared,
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

/// A finding kept, beside what its advisory says of itself while it is kept too.
struct FindingRow {
    artefact_digest: String,
    advisory: String,
    feed: String,
    component: String,
    path: String,
    severity: Option<String>,
    is_scored: bool,
    score: Option<f64>,
    fixed_version: Option<String>,
    is_version_compared: bool,
    aliases: Vec<String>,
    is_informational: bool,
}

impl FindingRow {
    fn aliased(self) -> AliasedFinding {
        AliasedFinding {
            finding: PublishedFinding {
                advisory: self.advisory,
                feed: self.feed,
                component: self.component,
                path: self.path,
                severity: self.severity,
                scoring: scoring_kept(self.is_scored, self.score),
                fixed_version: self.fixed_version,
                is_version_compared: self.is_version_compared,
                is_informational: self.is_informational,
            },
            aliases: self.aliases,
        }
    }
}

impl ArtefactFindings for PostgresFindings {
    async fn of(&self, digest: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        let rows = sqlx::query_as!(
            FindingRow,
            r#"SELECT finding.artefact_digest, finding.advisory_id AS advisory, finding.feed,
                      finding.component_purl AS component, finding.path, finding.severity,
                      finding.is_scored, finding.score, finding.fixed_version,
                      finding.is_version_compared,
                      coalesce((SELECT aliases FROM advisory
                                 WHERE advisory.feed = finding.feed
                                   AND advisory.id = finding.advisory_id), '{}') AS "aliases!",
                      coalesce((SELECT is_informational FROM advisory
                                 WHERE advisory.feed = finding.feed
                                   AND advisory.id = finding.advisory_id), false)
                        AS "is_informational!"
               FROM finding
               WHERE finding.artefact_digest = $1
               ORDER BY finding.component_purl, finding.path, finding.feed, finding.advisory_id"#,
            digest,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        Ok(each_vulnerability_once(
            rows.into_iter().map(FindingRow::aliased).collect(),
        ))
    }

    async fn of_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable> {
        let rows = sqlx::query_as!(
            FindingRow,
            r#"SELECT finding.artefact_digest, finding.advisory_id AS advisory, finding.feed,
                      finding.component_purl AS component, finding.path, finding.severity,
                      finding.is_scored, finding.score, finding.fixed_version,
                      finding.is_version_compared,
                      coalesce((SELECT aliases FROM advisory
                                 WHERE advisory.feed = finding.feed
                                   AND advisory.id = finding.advisory_id), '{}') AS "aliases!",
                      coalesce((SELECT is_informational FROM advisory
                                 WHERE advisory.feed = finding.feed
                                   AND advisory.id = finding.advisory_id), false)
                        AS "is_informational!"
               FROM finding
               WHERE finding.artefact_digest = ANY($1)
               ORDER BY finding.artefact_digest, finding.component_purl, finding.path,
                        finding.feed, finding.advisory_id"#,
            digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        let mut found: HashMap<String, Vec<AliasedFinding>> = HashMap::new();
        for row in rows {
            found
                .entry(row.artefact_digest.clone())
                .or_default()
                .push(row.aliased());
        }
        Ok(found
            .into_iter()
            .map(|(digest, found)| (digest, each_vulnerability_once(found)))
            .collect())
    }

    async fn matching_of(&self, digest: &str) -> Result<Matching, FindingsUnavailable> {
        vauban_outbox::settlement(&self.pool, COMPONENTS_EXTRACTED, INTEL, digest)
            .await
            .map(matching)
            .map_err(|error| FindingsUnavailable(Box::new(error)))
    }

    async fn matching_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Matching>, FindingsUnavailable> {
        let unsettled =
            vauban_outbox::unsettled_among(&self.pool, COMPONENTS_EXTRACTED, INTEL, digests)
                .await
                .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        Ok(digests
            .iter()
            .map(|digest| {
                let settlement = unsettled.get(digest).copied();
                let settlement = settlement.unwrap_or(Settlement::Settled);
                (digest.clone(), matching(settlement))
            })
            .collect())
    }
}

fn matching(settlement: Settlement) -> Matching {
    match settlement {
        Settlement::Settled => Matching::Settled,
        Settlement::Awaited => Matching::Awaited,
        Settlement::GivenUp => Matching::GivenUp,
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

    async fn advisories_first_found_in(
        &self,
        advisory_set: i64,
    ) -> Result<u64, FindingsUnavailable> {
        let found = sqlx::query_scalar!(
            r#"SELECT count(*) AS "found!"
                 FROM (SELECT DISTINCT feed, advisory_id FROM advisory_first_found
                        WHERE first_found_in = $1) AS new
                WHERE NOT EXISTS (
                      SELECT 1 FROM advisory_first_found AS earlier
                       WHERE earlier.feed = new.feed AND earlier.advisory_id = new.advisory_id
                         AND earlier.first_found_in < $1)
                  AND EXISTS (
                      SELECT 1 FROM advisory_exposure_total AS total
                       WHERE total.feed = new.feed AND total.advisory_id = new.advisory_id)"#,
            advisory_set,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(findings_unavailable)?;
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
        let first_found = first_found_in(&mut transaction, scope, &reached).await?;
        let scorings = scorings_of(&mut transaction, &reached).await?;
        transaction.commit().await.map_err(findings_unavailable)?;
        Ok(reached
            .into_iter()
            .zip(first_found)
            .zip(scorings)
            .map(|((reached, first_found_in), scoring)| reached.found(first_found_in, scoring))
            .collect())
    }

    async fn severities(&self, scope: &RegisterScope) -> Result<Vec<String>, FindingsUnavailable> {
        let mut transaction = planned_for_its_parameters(&self.pool).await?;
        let severities = sqlx::query_scalar!(
            r#"SELECT DISTINCT severity AS "severity!"
                 FROM (SELECT severity FROM advisory_exposure_total WHERE $1::uuid[] IS NULL
                        UNION ALL
                       SELECT severity FROM advisory_exposure WHERE authority = ANY($1)) AS stated
                WHERE severity IS NOT NULL ORDER BY 1"#,
            authorities_of(scope),
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(findings_unavailable)?;
        transaction.commit().await.map_err(findings_unavailable)?;
        Ok(severities)
    }

    async fn total(
        &self,
        scope: &RegisterScope,
        filter: &RegisterFilter,
    ) -> Result<RegisterTotal, FindingsUnavailable> {
        let mut transaction = planned_for_its_parameters(&self.pool).await?;
        let total = counted(&mut transaction, scope, filter).await?;
        transaction.commit().await.map_err(findings_unavailable)?;
        Ok(total)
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

    async fn recorded(&self, ids: &[String]) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        PostgresAdvisoryResolution::new(self.pool.clone())
            .recorded(ids)
            .await
    }
}

/// The holdings an advisory reaches, those released, its severity and those a fix is published for.
struct Reached {
    feed: String,
    advisory_id: String,
    affected: i64,
    released: i64,
    severity: Option<String>,
    fixed: i64,
}

impl Reached {
    fn found(self, first_found_in: Option<i64>, scoring: Scoring) -> FoundAdvisory {
        FoundAdvisory {
            feed: self.feed,
            advisory: self.advisory_id,
            severity: self.severity,
            is_fix_available: self.fixed > 0,
            affected: u64::try_from(self.affected).unwrap_or(0),
            released: u64::try_from(self.released).unwrap_or(0),
            first_found_in,
            scoring,
        }
    }
}

/// The advisory set each of `reached` first reached a holding of the scope in, in their order; none
/// for one that did before this was kept.
async fn first_found_in(
    connection: &mut PgConnection,
    scope: &RegisterScope,
    reached: &[Reached],
) -> Result<Vec<Option<i64>>, FindingsUnavailable> {
    let feeds: Vec<&str> = reached.iter().map(|each| each.feed.as_str()).collect();
    let ids: Vec<&str> = reached
        .iter()
        .map(|each| each.advisory_id.as_str())
        .collect();
    sqlx::query_scalar!(
        r#"SELECT (SELECT nullif(min(first_found_in), 0) FROM advisory_first_found AS found
                    WHERE found.feed = reached.feed AND found.advisory_id = reached.advisory_id
                      AND ($3::uuid[] IS NULL OR found.authority = ANY($3)))
             FROM unnest($1::text[], $2::text[]) WITH ORDINALITY
                  AS reached (feed, advisory_id, position)
            ORDER BY position"#,
        &feeds as &[&str],
        &ids as &[&str],
        authorities_of(scope),
    )
    .fetch_all(connection)
    .await
    .map_err(findings_unavailable)
}

/// The score each of `reached` states, in their order.
async fn scorings_of(
    connection: &mut PgConnection,
    reached: &[Reached],
) -> Result<Vec<Scoring>, FindingsUnavailable> {
    let feeds: Vec<&str> = reached.iter().map(|each| each.feed.as_str()).collect();
    let ids: Vec<&str> = reached
        .iter()
        .map(|each| each.advisory_id.as_str())
        .collect();
    let rows = sqlx::query!(
        r#"SELECT coalesce((SELECT is_scored FROM advisory
                              WHERE advisory.feed = reached.feed
                                AND advisory.id = reached.advisory_id), false) AS "is_scored!",
                  (SELECT score FROM advisory
                    WHERE advisory.feed = reached.feed AND advisory.id = reached.advisory_id) AS score
             FROM unnest($1::text[], $2::text[]) WITH ORDINALITY
                  AS reached (feed, advisory_id, position)
            ORDER BY position"#,
        &feeds as &[&str],
        &ids as &[&str],
    )
    .fetch_all(connection)
    .await
    .map_err(findings_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|row| scoring_kept(row.is_scored, row.score))
        .collect())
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
        r#"SELECT feed, advisory_id, affected, released, severity, fixed
             FROM advisory_exposure_total
            WHERE ($1::bigint IS NULL
               OR (released, affected) < ($1, $2)
               OR ((released, affected) = ($1, $2) AND (feed, advisory_id) > ($3, $4)))
              AND ($6::text IS NULL OR severity = $6)
              AND ($7::boolean IS NULL OR (fixed > 0) = $7)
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
        r#"SELECT feed, advisory_id, affected AS "affected!", released AS "released!", severity,
                  fixed AS "fixed!"
             FROM (SELECT feed, advisory_id, sum(affected)::bigint AS affected,
                          sum(released)::bigint AS released, max(severity) AS severity,
                          sum(fixed)::bigint AS fixed
                     FROM advisory_exposure
                    WHERE authority = ANY($1)
                    GROUP BY feed, advisory_id) AS reached
            WHERE ($2::bigint IS NULL
               OR (released, affected) < ($2, $3)
               OR ((released, affected) = ($2, $3) AND (feed, advisory_id) > ($4, $5)))
              AND ($7::text IS NULL OR severity = $7)
              AND ($8::boolean IS NULL OR (fixed > 0) = $8)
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

/// The advisories passing `filter`, and the holdings any of them reaches, each once. Every advisory
/// found in a released holding reaches it, so only a severity or a fix has the advisories of a
/// holding looked up.
async fn counted(
    connection: &mut PgConnection,
    scope: &RegisterScope,
    filter: &RegisterFilter,
) -> Result<RegisterTotal, FindingsUnavailable> {
    let counted = sqlx::query!(
        r#"WITH reached AS (
               SELECT feed, advisory_id, released, severity, fixed FROM advisory_exposure_total
                WHERE $1::uuid[] IS NULL
                UNION ALL
               SELECT feed, advisory_id, sum(released)::bigint, max(severity), sum(fixed)::bigint
                 FROM advisory_exposure WHERE authority = ANY($1) GROUP BY feed, advisory_id),
           passing AS MATERIALIZED (
               SELECT feed, advisory_id FROM reached
                WHERE ($2::text IS NULL OR severity = $2)
                  AND ($3::boolean IS NULL OR (fixed > 0) = $3)
                  AND (NOT $4::boolean OR released > 0))
           SELECT (SELECT count(*) FROM passing) AS "advisories!",
                  coalesce(sum(CASE WHEN $4 THEN held.released_holdings
                                    ELSE held.holdings END), 0)::bigint AS "holdings!"
             FROM held_digest AS held
            WHERE ($1 IS NULL OR held.authority = ANY($1))
              AND EXISTS (
                  SELECT 1 FROM exposed_advisory AS exposed
                   WHERE exposed.digest = held.digest
                     AND (($2 IS NULL AND $3 IS NULL)
                       OR (exposed.feed, exposed.advisory_id) IN (
                          SELECT feed, advisory_id FROM passing)))"#,
        authorities_of(scope),
        filter.severity.as_deref(),
        filter.is_fix_available,
        filter.is_released_only,
    )
    .fetch_one(connection)
    .await
    .map_err(findings_unavailable)?;
    Ok(RegisterTotal {
        advisories: u64::try_from(counted.advisories).unwrap_or(0),
        holdings: u64::try_from(counted.holdings).unwrap_or(0),
    })
}
