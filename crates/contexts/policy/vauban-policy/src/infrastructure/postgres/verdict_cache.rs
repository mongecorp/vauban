//! Verdicts cached in PostgreSQL under their key.

use sqlx::PgPool;
use time::OffsetDateTime;

use vauban_policy_contract::VerdictState;

use crate::application::port::{CachedVerdictStates, VerdictCache, VerdictCacheError};
use crate::domain::{Denial, DenialRef, Judged, Severity, UnevaluableReason, Verdict, VerdictKey};

pub struct PostgresVerdictCache {
    pool: PgPool,
}

impl PostgresVerdictCache {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

struct VerdictRow {
    state: String,
    reason: Option<String>,
    denial_ref: Option<String>,
}

struct DenialRow {
    rule: String,
    rule_author: String,
    rule_modified_at: OffsetDateTime,
    advisory: Option<String>,
    component: Option<String>,
    path: Option<String>,
    authority: Option<uuid::Uuid>,
    repository: Option<String>,
    artefact_digest: Option<String>,
    advisory_set_version: Option<i64>,
    severity: Option<String>,
    fixed_version: Option<String>,
}

impl CachedVerdictStates for PostgresVerdictCache {
    async fn states(
        &self,
        keys: &[VerdictKey],
    ) -> Result<Vec<Option<VerdictState>>, VerdictCacheError> {
        let column = |field: fn(&VerdictKey) -> String| keys.iter().map(field).collect::<Vec<_>>();
        let versions = |field: fn(&VerdictKey) -> i64| keys.iter().map(field).collect::<Vec<_>>();
        let rows = sqlx::query!(
            r#"SELECT k.n AS "n!", v.state
                 FROM unnest($1::text[], $2::text[], $3::bigint[], $4::bigint[], $5::bigint[],
                             $6::bigint[])
                      WITH ORDINALITY
                      AS k(repository, digest, facts, matched, policy, waivers, n)
                 JOIN verdict v
                   ON v.repository = k.repository AND v.artefact_digest = k.digest
                  AND v.artefact_facts_version = k.facts AND v.matched_facts_version = k.matched
                  AND v.policy_version = k.policy AND v.waiver_set_version = k.waivers
                  AND (v.valid_until IS NULL OR v.valid_until > now())"#,
            &column(|key| key.repository.clone()),
            &column(|key| key.artefact_digest.clone()),
            &versions(|key| key.artefact_facts_version),
            &versions(|key| key.matched_facts_version),
            &versions(|key| key.policy_version),
            &versions(|key| key.waiver_set_version),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let mut states = vec![None; keys.len()];
        for row in rows {
            let at = usize::try_from(row.n - 1).map_err(|_| malformed("a key's position"))?;
            states[at] = Some(state_of(&row.state)?);
        }
        Ok(states)
    }
}

fn state_of(text: &str) -> Result<VerdictState, VerdictCacheError> {
    match text {
        "compliant" => Ok(VerdictState::Compliant),
        "non_compliant" => Ok(VerdictState::NonCompliant),
        "unevaluable" => Ok(VerdictState::Unevaluable),
        _ => Err(malformed("a verdict state")),
    }
}

impl VerdictCache for PostgresVerdictCache {
    async fn find(&self, key: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        let row = sqlx::query_as!(
            VerdictRow,
            "SELECT state, reason, denial_ref FROM verdict
             WHERE repository = $1 AND artefact_digest = $2 AND artefact_facts_version = $3
               AND matched_facts_version = $4 AND policy_version = $5 AND waiver_set_version = $6
               AND (valid_until IS NULL OR valid_until > now())",
            key.repository,
            key.artefact_digest,
            key.artefact_facts_version,
            key.matched_facts_version,
            key.policy_version,
            key.waiver_set_version,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let denial = match &row.denial_ref {
            Some(reference) => Some(
                denial_under(&self.pool, reference)
                    .await?
                    .ok_or_else(|| malformed("a verdict naming a denial never kept"))?,
            ),
            None => None,
        };
        verdict_of(key.clone(), row, denial).map(Some)
    }

    async fn keep(
        &self,
        verdict: &Verdict,
        valid_until: Option<OffsetDateTime>,
    ) -> Result<(), VerdictCacheError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        if let Verdict::NonCompliant { denial, .. } = verdict {
            sqlx::query!(
                "INSERT INTO denial
                   (ref, rule, rule_author, rule_modified_at, advisory, component, path, authority,
                    repository, artefact_digest, advisory_set_version, severity, fixed_version)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                 ON CONFLICT (ref) DO NOTHING",
                denial.reference.as_str(),
                denial.rule,
                denial.rule_author,
                denial.rule_modified_at,
                denial.advisory,
                denial.component,
                denial.path,
                denial.authority,
                denial
                    .judged
                    .as_ref()
                    .map(|judged| judged.repository.as_str()),
                denial
                    .judged
                    .as_ref()
                    .map(|judged| judged.artefact.as_str()),
                denial.judged.as_ref().map(|judged| judged.advisory_set),
                denial.severity.map(Severity::as_str),
                denial.fixed_version,
            )
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        }
        let key = verdict.key();
        sqlx::query!(
            "INSERT INTO verdict
               (repository, artefact_digest, artefact_facts_version, matched_facts_version,
                policy_version, advisory_set_version, waiver_set_version, state, denial_ref,
                reason, valid_until)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT DO NOTHING",
            key.repository,
            key.artefact_digest,
            key.artefact_facts_version,
            key.matched_facts_version,
            key.policy_version,
            key.advisory_set_version,
            key.waiver_set_version,
            state_text(verdict),
            denial_ref(verdict),
            reason(verdict).map(reason_text),
            valid_until,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)
    }
}

fn verdict_of(
    key: VerdictKey,
    row: VerdictRow,
    denial: Option<Denial>,
) -> Result<Verdict, VerdictCacheError> {
    match (row.state.as_str(), row.reason, denial) {
        ("compliant", None, None) => Ok(Verdict::Compliant { key }),
        ("non_compliant", None, Some(denial)) => Ok(Verdict::NonCompliant {
            key,
            denial: Box::new(denial),
        }),
        ("unevaluable", Some(reason), None) => Ok(Verdict::Unevaluable {
            key,
            reason: reason_of(&reason)?,
        }),
        _ => Err(malformed("a verdict of no known shape")),
    }
}

fn state_text(verdict: &Verdict) -> &'static str {
    match verdict {
        Verdict::Compliant { .. } => "compliant",
        Verdict::NonCompliant { .. } => "non_compliant",
        Verdict::Unevaluable { .. } => "unevaluable",
    }
}

fn denial_ref(verdict: &Verdict) -> Option<&str> {
    match verdict {
        Verdict::NonCompliant { denial, .. } => Some(denial.reference.as_str()),
        _ => None,
    }
}

fn reason(verdict: &Verdict) -> Option<UnevaluableReason> {
    match verdict {
        Verdict::Unevaluable { reason, .. } => Some(*reason),
        _ => None,
    }
}

fn reason_text(reason: UnevaluableReason) -> &'static str {
    match reason {
        UnevaluableReason::CompositionUnknown => "composition_unknown",
        UnevaluableReason::CompositionNotRecorded => "composition_not_recorded",
        UnevaluableReason::CompositionPartial => "composition_partial",
        UnevaluableReason::ProvenanceUnverifiable => "provenance_unverifiable",
        UnevaluableReason::PolicyInputsUnavailable => "policy_inputs_unavailable",
    }
}

fn reason_of(text: &str) -> Result<UnevaluableReason, VerdictCacheError> {
    match text {
        "composition_unknown" => Ok(UnevaluableReason::CompositionUnknown),
        "composition_not_recorded" => Ok(UnevaluableReason::CompositionNotRecorded),
        "composition_partial" => Ok(UnevaluableReason::CompositionPartial),
        "provenance_unverifiable" => Ok(UnevaluableReason::ProvenanceUnverifiable),
        "policy_inputs_unavailable" => Ok(UnevaluableReason::PolicyInputsUnavailable),
        _ => Err(malformed("an unevaluable reason of no known kind")),
    }
}

fn malformed(what: &'static str) -> VerdictCacheError {
    VerdictCacheError::Unavailable(what.into())
}

fn unavailable(error: sqlx::Error) -> VerdictCacheError {
    VerdictCacheError::Unavailable(Box::new(error))
}

/// The denial kept under `reference`, if any.
pub(super) async fn denial_under(
    pool: &PgPool,
    reference: &str,
) -> Result<Option<Denial>, VerdictCacheError> {
    let row = sqlx::query_as!(
        DenialRow,
        "SELECT rule, rule_author, rule_modified_at, advisory, component, path, authority,
                repository, artefact_digest, advisory_set_version, severity, fixed_version
         FROM denial WHERE ref = $1",
        reference,
    )
    .fetch_optional(pool)
    .await
    .map_err(unavailable)?;
    Ok(row.map(|row| Denial {
        reference: DenialRef::from_kept(reference.to_owned()),
        rule: row.rule,
        rule_author: row.rule_author,
        rule_modified_at: row.rule_modified_at,
        advisory: row.advisory,
        component: row.component,
        path: row.path,
        authority: row.authority,
        judged: judged(
            row.repository,
            row.artefact_digest,
            row.advisory_set_version,
        ),
        severity: row
            .severity
            .as_deref()
            .map(|stated| Severity::as_stated(Some(stated))),
        fixed_version: row.fixed_version,
    }))
}

fn judged(
    repository: Option<String>,
    artefact: Option<String>,
    advisory_set: Option<i64>,
) -> Option<Judged> {
    Some(Judged {
        repository: repository?,
        artefact: artefact?,
        advisory_set: advisory_set?,
    })
}
