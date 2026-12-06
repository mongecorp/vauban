//! Verdicts cached in PostgreSQL under their key.

use sqlx::PgPool;
use time::OffsetDateTime;

use crate::application::port::{VerdictCache, VerdictCacheError};
use crate::domain::{Denial, DenialRef, UnevaluableReason, Verdict, VerdictKey};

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
    rule: Option<String>,
    rule_author: Option<String>,
    rule_modified_at: Option<OffsetDateTime>,
    advisory: Option<String>,
    component: Option<String>,
    path: Option<String>,
}

impl VerdictCache for PostgresVerdictCache {
    async fn find(&self, key: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        let row = sqlx::query_as!(
            VerdictRow,
            r#"SELECT verdict.state, verdict.reason, verdict.denial_ref,
                      denial.rule AS "rule?", denial.rule_author AS "rule_author?",
                      denial.rule_modified_at AS "rule_modified_at?",
                      denial.advisory, denial.component, denial.path
               FROM verdict LEFT JOIN denial ON denial.ref = verdict.denial_ref
               WHERE verdict.repository = $1 AND verdict.artefact_digest = $2
                 AND verdict.artefact_facts_version = $3 AND verdict.policy_version = $4
                 AND verdict.advisory_set_version = $5 AND verdict.waiver_set_version = $6"#,
            key.repository,
            key.artefact_digest,
            key.artefact_facts_version,
            key.policy_version,
            key.advisory_set_version,
            key.waiver_set_version,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        row.map(|row| verdict_of(key.clone(), row)).transpose()
    }

    async fn keep(&self, verdict: &Verdict) -> Result<(), VerdictCacheError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        if let Verdict::NonCompliant { denial, .. } = verdict {
            sqlx::query!(
                "INSERT INTO denial (ref, rule, rule_author, rule_modified_at, advisory, component, path)
                 VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (ref) DO NOTHING",
                denial.reference.as_str(),
                denial.rule,
                denial.rule_author,
                denial.rule_modified_at,
                denial.advisory,
                denial.component,
                denial.path,
            )
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        }
        let key = verdict.key();
        sqlx::query!(
            "INSERT INTO verdict
               (repository, artefact_digest, artefact_facts_version, policy_version,
                advisory_set_version, waiver_set_version, state, denial_ref, reason)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING",
            key.repository,
            key.artefact_digest,
            key.artefact_facts_version,
            key.policy_version,
            key.advisory_set_version,
            key.waiver_set_version,
            state_text(verdict),
            denial_ref(verdict),
            reason(verdict).map(reason_text),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)
    }
}

fn verdict_of(key: VerdictKey, row: VerdictRow) -> Result<Verdict, VerdictCacheError> {
    match (row.state.as_str(), row.reason, row.denial_ref) {
        ("compliant", None, None) => Ok(Verdict::Compliant { key }),
        ("non_compliant", None, Some(reference)) => Ok(Verdict::NonCompliant {
            key,
            denial: Denial {
                reference: DenialRef::from_kept(reference),
                rule: row
                    .rule
                    .ok_or_else(|| malformed("a denial without its rule"))?,
                rule_author: row
                    .rule_author
                    .ok_or_else(|| malformed("a denial without its rule's author"))?,
                rule_modified_at: row
                    .rule_modified_at
                    .ok_or_else(|| malformed("a denial without its rule's last change"))?,
                advisory: row.advisory,
                component: row.component,
                path: row.path,
            },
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
        UnevaluableReason::CompositionPartial => "composition_partial",
        UnevaluableReason::ProvenanceUnverifiable => "provenance_unverifiable",
        UnevaluableReason::PolicyInputsUnavailable => "policy_inputs_unavailable",
    }
}

fn reason_of(text: &str) -> Result<UnevaluableReason, VerdictCacheError> {
    match text {
        "composition_unknown" => Ok(UnevaluableReason::CompositionUnknown),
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
