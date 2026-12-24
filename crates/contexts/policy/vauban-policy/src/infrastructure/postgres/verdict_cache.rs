//! Verdicts cached in PostgreSQL under their key.

use std::collections::HashSet;

use serde_json::Value;
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use vauban_intel::contract::BaseScore;
use vauban_policy_contract::VerdictState;
use vauban_provenance::contract::SignatureShortfall;

use crate::application::port::{CachedVerdictStates, KeptVerdict, VerdictCache, VerdictCacheError};
use crate::domain::{
    Denial, DenialRef, Judged, LicenceShortfall, ProvenanceShortfall, RefusalKind, Severity,
    SupplyStanding, UnevaluableReason, Verdict, VerdictKey,
};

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
    denial: Option<Json<DenialRow>>,
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
struct DenialRow {
    rule: String,
    rule_author: String,
    #[serde(with = "time::serde::rfc3339")]
    rule_modified_at: OffsetDateTime,
    advisory: Option<String>,
    component: Option<String>,
    path: Option<String>,
    authority: Option<uuid::Uuid>,
    repository: Option<String>,
    artefact_digest: Option<String>,
    advisory_set_version: Option<i64>,
    severity: Option<String>,
    severity_stated: Option<bool>,
    score_stated: Option<bool>,
    version_compared: Option<bool>,
    score: Option<f64>,
    fixed_version: Option<String>,
    signature: Option<String>,
    signature_signer: Option<String>,
    signature_signer_issuer: Option<String>,
    signature_trusted_by: Option<String>,
    signature_algorithm: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    age_counted_from: Option<OffsetDateTime>,
    provenance: Option<Json<ProvenanceShortfall>>,
    rule_kind: Option<String>,
    licence: Option<Json<LicenceShortfall>>,
    supplied: Option<Json<SupplyStanding>>,
}

impl CachedVerdictStates for PostgresVerdictCache {
    async fn states(
        &self,
        keys: &[VerdictKey],
    ) -> Result<Vec<Option<VerdictState>>, VerdictCacheError> {
        let columns = KeyColumns::of(keys.iter());
        let rows = sqlx::query!(
            r#"SELECT k.n AS "n!", v.state, v.reason
                 FROM unnest($1::text[], $2::text[], $3::bigint[], $4::bigint[], $5::bigint[],
                             $6::bigint[], $7::bigint[], $8::text[], $9::bigint[])
                      WITH ORDINALITY
                      AS k(repository, digest, facts, matched, provenance, policy, waivers,
                           signing, advisory, n)
                 JOIN verdict v
                   ON v.repository = k.repository AND v.artefact_digest = k.digest
                  AND v.artefact_facts_version = k.facts AND v.matched_facts_version = k.matched
                  AND v.provenance_revision = k.provenance AND v.signing_indexes = k.signing
                  AND v.policy_version = k.policy AND v.waiver_set_version = k.waivers
                  AND (NOT v.is_judged_on_claims OR v.advisory_set_version = k.advisory)
                  AND (v.valid_until IS NULL OR v.valid_until > now())"#,
            &columns.repositories,
            &columns.digests,
            &columns.facts,
            &columns.matched,
            &columns.provenance,
            &columns.policy,
            &columns.waivers,
            &columns.signing,
            &columns.advisory_sets,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let mut states = vec![None; keys.len()];
        for row in rows {
            let at = usize::try_from(row.n - 1).map_err(|_| malformed("a key's position"))?;
            states[at] = state_of(&row.state, row.reason.as_deref())?;
        }
        Ok(states)
    }
}

/// None for a reason only a newer version knows, or that this one never keeps.
fn state_of(text: &str, reason: Option<&str>) -> Result<Option<VerdictState>, VerdictCacheError> {
    match text {
        "compliant" => Ok(Some(VerdictState::Compliant)),
        "non_compliant" => Ok(Some(VerdictState::NonCompliant)),
        "unevaluable" => Ok(reason
            .and_then(reason_of)
            .map(|_| VerdictState::Unevaluable)),
        _ => Err(malformed("a verdict state")),
    }
}

impl VerdictCache for PostgresVerdictCache {
    async fn find(&self, key: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        let row = sqlx::query!(
            r#"SELECT v.state, v.reason, v.denial_ref,
                      (SELECT to_jsonb(d) FROM denial d WHERE d.ref = v.denial_ref)
                          AS "denial: Json<DenialRow>"
                 FROM verdict v
                WHERE v.repository = $1 AND v.artefact_digest = $2
                  AND v.artefact_facts_version = $3 AND v.matched_facts_version = $4
                  AND v.provenance_revision = $5 AND v.signing_indexes = $8
                  AND v.policy_version = $6 AND v.waiver_set_version = $7
                  AND (NOT v.is_judged_on_claims OR v.advisory_set_version = $9)
                  AND (v.valid_until IS NULL OR v.valid_until > now())"#,
            key.repository,
            key.artefact_digest,
            key.artefact_facts_version,
            key.matched_facts_version,
            key.provenance_revision,
            key.policy_version,
            key.waiver_set_version,
            key.signing_indexes,
            key.advisory_set_version,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let verdict = VerdictRow {
            state: row.state,
            reason: row.reason,
            denial_ref: row.denial_ref,
            denial: row.denial,
        };
        verdict_of(key.clone(), verdict)
    }

    async fn ever_judged(&self, key: &VerdictKey) -> Result<bool, VerdictCacheError> {
        let judged = self.ever_judged_among(std::slice::from_ref(key)).await?;
        Ok(judged == [true])
    }

    async fn ever_judged_among(&self, keys: &[VerdictKey]) -> Result<Vec<bool>, VerdictCacheError> {
        let (repositories, digests): (Vec<String>, Vec<String>) = keys
            .iter()
            .map(|key| (key.repository.clone(), key.artefact_digest.clone()))
            .unzip();
        sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM verdict v
                               WHERE v.repository = asked.repository
                                 AND v.artefact_digest = asked.digest) AS "judged!"
                 FROM unnest($1::text[], $2::text[]) WITH ORDINALITY
                      AS asked(repository, digest, n)
                ORDER BY asked.n"#,
            &repositories,
            &digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn find_among(
        &self,
        keys: &[VerdictKey],
    ) -> Result<Vec<Option<Verdict>>, VerdictCacheError> {
        let columns = KeyColumns::of(keys.iter());
        let rows = sqlx::query!(
            r#"SELECT k.n AS "n!", v.state, v.reason, v.denial_ref,
                      (SELECT to_jsonb(d) FROM denial d WHERE d.ref = v.denial_ref)
                          AS "denial: Json<DenialRow>"
                 FROM unnest($1::text[], $2::text[], $3::bigint[], $4::bigint[], $5::bigint[],
                             $6::bigint[], $7::bigint[], $8::text[], $9::bigint[])
                      WITH ORDINALITY
                      AS k(repository, digest, facts, matched, provenance, policy, waivers,
                           signing, advisory, n)
                 JOIN verdict v
                   ON v.repository = k.repository AND v.artefact_digest = k.digest
                  AND v.artefact_facts_version = k.facts AND v.matched_facts_version = k.matched
                  AND v.provenance_revision = k.provenance AND v.signing_indexes = k.signing
                  AND v.policy_version = k.policy AND v.waiver_set_version = k.waivers
                  AND (NOT v.is_judged_on_claims OR v.advisory_set_version = k.advisory)
                  AND (v.valid_until IS NULL OR v.valid_until > now())"#,
            &columns.repositories,
            &columns.digests,
            &columns.facts,
            &columns.matched,
            &columns.provenance,
            &columns.policy,
            &columns.waivers,
            &columns.signing,
            &columns.advisory_sets,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let mut found = vec![None; keys.len()];
        for row in rows {
            let at = usize::try_from(row.n - 1).map_err(|_| malformed("a key's position"))?;
            let verdict = VerdictRow {
                state: row.state,
                reason: row.reason,
                denial_ref: row.denial_ref,
                denial: row.denial,
            };
            found[at] = verdict_of(keys[at].clone(), verdict)?;
        }
        Ok(found)
    }

    async fn keep(
        &self,
        verdict: &Verdict,
        valid_until: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        let kept = KeptVerdict {
            verdict: verdict.clone(),
            valid_until,
            is_judged_on_claims: false,
        };
        let held = self.keep_among(&[kept]).await?;
        Ok(held.into_iter().next().unwrap_or_else(|| verdict.clone()))
    }

    async fn keep_among(
        &self,
        verdicts: &[KeptVerdict],
    ) -> Result<Vec<Verdict>, VerdictCacheError> {
        let replacing = loop {
            if let Some(replacing) = self.kept_unless_held(verdicts).await? {
                break replacing;
            }
        };
        if replacing.len() == verdicts.len() {
            return Ok(replacing.into_iter().map(|kept| kept.verdict).collect());
        }
        let keys: Vec<VerdictKey> = verdicts
            .iter()
            .map(|kept| kept.verdict.key().clone())
            .collect();
        let found = self.find_among(&keys).await?;
        Ok(found
            .into_iter()
            .zip(verdicts)
            .map(|(found, kept)| found.unwrap_or_else(|| kept.verdict.clone()))
            .collect())
    }
}

impl PostgresVerdictCache {
    /// Keeps each of `verdicts` whose key holds none, once, and answers those kept; or keeps
    /// nothing and answers none, where another judgement kept one of them meanwhile.
    async fn kept_unless_held(
        &self,
        verdicts: &[KeptVerdict],
    ) -> Result<Option<Vec<KeptVerdict>>, VerdictCacheError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let is_held = held_among(&mut transaction, verdicts).await?;
        let mut keys = HashSet::new();
        let replacing: Vec<KeptVerdict> = verdicts
            .iter()
            .zip(is_held)
            .filter(|(kept, is_held)| !is_held && keys.insert(kept.verdict.key()))
            .map(|(kept, _)| kept.clone())
            .collect();
        keep_denials(&mut transaction, &replacing).await?;
        let kept = keep_verdicts(&mut transaction, &replacing).await?;
        if kept < replacing.len() as u64 {
            transaction.rollback().await.map_err(unavailable)?;
            return Ok(None);
        }
        transaction.commit().await.map_err(unavailable)?;
        Ok(Some(replacing))
    }
}

/// Whether a verdict still holds under each of these keys. Those kept there are locked until the
/// transaction ends, so that of two judgements replacing one, the second sees the first's.
async fn held_among(
    transaction: &mut PgConnection,
    verdicts: &[KeptVerdict],
) -> Result<Vec<bool>, VerdictCacheError> {
    let columns = KeyColumns::of(verdicts.iter().map(|kept| kept.verdict.key()));
    let kept = sqlx::query!(
        r#"SELECT k.n AS "n!",
                  (v.valid_until IS NULL OR v.valid_until > now())
                  AND (NOT v.is_judged_on_claims OR v.advisory_set_version = k.advisory)
                  AND (v.reason IS NULL OR v.reason NOT IN ('composition_unknown',
                                                            'composition_unknown_judged'))
                      AS "is_held!"
             FROM unnest($1::text[], $2::text[], $3::bigint[], $4::bigint[], $5::bigint[],
                         $6::bigint[], $7::bigint[], $8::text[], $9::bigint[])
                  WITH ORDINALITY
                  AS k(repository, digest, facts, matched, provenance, policy, waivers,
                       signing, advisory, n)
             JOIN verdict v
               ON v.repository = k.repository AND v.artefact_digest = k.digest
              AND v.artefact_facts_version = k.facts AND v.matched_facts_version = k.matched
              AND v.provenance_revision = k.provenance AND v.signing_indexes = k.signing
              AND v.policy_version = k.policy AND v.waiver_set_version = k.waivers
            ORDER BY k.repository, k.digest, k.facts, k.matched, k.provenance, k.policy, k.waivers
              FOR UPDATE OF v"#,
        &columns.repositories,
        &columns.digests,
        &columns.facts,
        &columns.matched,
        &columns.provenance,
        &columns.policy,
        &columns.waivers,
        &columns.signing,
        &columns.advisory_sets,
    )
    .fetch_all(transaction)
    .await
    .map_err(unavailable)?;
    let mut is_held = vec![false; verdicts.len()];
    for row in kept {
        let at = usize::try_from(row.n - 1).map_err(|_| malformed("a key's position"))?;
        is_held[at] = row.is_held;
    }
    Ok(is_held)
}

/// In the order of their references, so that two pages kept at once never wait for each other.
async fn keep_denials(
    transaction: &mut PgConnection,
    verdicts: &[KeptVerdict],
) -> Result<(), VerdictCacheError> {
    let denials: Vec<Value> = verdicts
        .iter()
        .filter_map(|kept| match &kept.verdict {
            Verdict::NonCompliant { denial, .. } => Some(denial_row(denial)),
            _ => None,
        })
        .collect::<Result<_, _>>()
        .map_err(|_| malformed("a denial"))?;
    if denials.is_empty() {
        return Ok(());
    }
    sqlx::query!(
        "INSERT INTO denial
           (ref, rule, rule_author, rule_modified_at, advisory, component, path, authority,
           repository, artefact_digest, advisory_set_version, severity, score, fixed_version,
            signature, signature_signer, signature_signer_issuer, signature_trusted_by,
            signature_algorithm, provenance, age_counted_from, rule_kind, licence, severity_stated,
            score_stated, supplied, version_compared)
         SELECT ref, rule, rule_author, rule_modified_at, advisory, component, path, authority,
                repository, artefact_digest, advisory_set_version, severity, score,
                fixed_version, signature, signature_signer, signature_signer_issuer,
                signature_trusted_by, signature_algorithm, provenance, age_counted_from, rule_kind,
                licence, severity_stated, score_stated, supplied, version_compared
           FROM jsonb_populate_recordset(NULL::denial, $1)
          ORDER BY ref
         ON CONFLICT (ref) DO NOTHING",
        Value::Array(denials),
    )
    .execute(transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// In the order of their keys, for the same reason; each replaces only one that holds no longer,
/// and those kept are counted.
async fn keep_verdicts(
    transaction: &mut PgConnection,
    verdicts: &[KeptVerdict],
) -> Result<u64, VerdictCacheError> {
    let columns = KeyColumns::of(verdicts.iter().map(|kept| kept.verdict.key()));
    let advisory_sets: Vec<i64> = verdicts
        .iter()
        .map(|kept| kept.verdict.key().advisory_set_version)
        .collect();
    let states: Vec<&str> = verdicts
        .iter()
        .map(|kept| state_text(&kept.verdict))
        .collect();
    let denial_refs: Vec<Option<&str>> = verdicts
        .iter()
        .map(|kept| denial_ref(&kept.verdict))
        .collect();
    let reasons: Vec<Option<&str>> = verdicts
        .iter()
        .map(|kept| reason(&kept.verdict).map(reason_text))
        .collect();
    let valid_until: Vec<Option<OffsetDateTime>> =
        verdicts.iter().map(|kept| kept.valid_until).collect();
    let on_claims: Vec<bool> = verdicts
        .iter()
        .map(|kept| kept.is_judged_on_claims)
        .collect();
    let kept = sqlx::query!(
        "INSERT INTO verdict
           (repository, artefact_digest, artefact_facts_version, matched_facts_version,
            provenance_revision, policy_version, waiver_set_version, advisory_set_version,
            state, denial_ref, reason, valid_until, signing_indexes, is_judged_on_claims,
            is_end_known)
         SELECT *, true FROM unnest($1::text[], $2::text[], $3::bigint[], $4::bigint[], $5::bigint[],
                       $6::bigint[], $7::bigint[], $8::bigint[], $9::text[], $10::text[],
                       $11::text[], $12::timestamptz[], $13::text[], $14::boolean[])
          ORDER BY 1, 2, 3, 4, 5, 6, 7
         ON CONFLICT (repository, artefact_digest, artefact_facts_version, matched_facts_version,
                      provenance_revision, policy_version, waiver_set_version)
         DO UPDATE SET advisory_set_version = excluded.advisory_set_version,
                       state = excluded.state, denial_ref = excluded.denial_ref,
                       reason = excluded.reason, valid_until = excluded.valid_until,
                       is_end_known = excluded.is_end_known,
                       signing_indexes = excluded.signing_indexes,
                       is_judged_on_claims = excluded.is_judged_on_claims
          WHERE verdict.valid_until <= now()
             OR verdict.signing_indexes <> excluded.signing_indexes
             OR verdict.is_judged_on_claims
                AND verdict.advisory_set_version <> excluded.advisory_set_version
             OR verdict.reason IN ('composition_unknown', 'composition_unknown_judged')",
        &columns.repositories,
        &columns.digests,
        &columns.facts,
        &columns.matched,
        &columns.provenance,
        &columns.policy,
        &columns.waivers,
        &advisory_sets,
        &states as &[&str],
        &denial_refs as &[Option<&str>],
        &reasons as &[Option<&str>],
        &valid_until as &[Option<OffsetDateTime>],
        &columns.signing,
        &on_claims,
    )
    .execute(transaction)
    .await
    .map_err(unavailable)?;
    Ok(kept.rows_affected())
}

/// The keys verdicts are found under, a column at a time.
#[derive(Default)]
struct KeyColumns {
    repositories: Vec<String>,
    digests: Vec<String>,
    facts: Vec<i64>,
    matched: Vec<i64>,
    provenance: Vec<i64>,
    policy: Vec<i64>,
    waivers: Vec<i64>,
    signing: Vec<String>,
    advisory_sets: Vec<i64>,
}

impl KeyColumns {
    fn of<'a>(keys: impl Iterator<Item = &'a VerdictKey>) -> Self {
        let mut columns = Self::default();
        for key in keys {
            columns.repositories.push(key.repository.clone());
            columns.digests.push(key.artefact_digest.clone());
            columns.facts.push(key.artefact_facts_version);
            columns.matched.push(key.matched_facts_version);
            columns.provenance.push(key.provenance_revision);
            columns.policy.push(key.policy_version);
            columns.waivers.push(key.waiver_set_version);
            columns.signing.push(key.signing_indexes.clone());
            columns.advisory_sets.push(key.advisory_set_version);
        }
        columns
    }
}

fn denial_row(denial: &Denial) -> Result<Value, serde_json::Error> {
    let signer = denial
        .signature
        .as_ref()
        .and_then(SignatureShortfall::signer);
    let judged = denial.judged.as_ref();
    let mut row = serde_json::to_value(DenialRow {
        rule: denial.rule.clone(),
        rule_author: denial.rule_author.clone(),
        rule_modified_at: denial.rule_modified_at,
        advisory: denial.advisory.clone(),
        component: denial.component.clone(),
        path: denial.path.clone(),
        authority: denial.authority,
        repository: judged.map(|judged| judged.repository.clone()),
        artefact_digest: judged.map(|judged| judged.artefact.clone()),
        advisory_set_version: judged.map(|judged| judged.advisory_set),
        severity: denial.severity.map(|severity| severity.as_str().to_owned()),
        severity_stated: denial.is_severity_stated,
        score_stated: denial.is_score_stated,
        version_compared: denial.is_version_compared,
        score: denial.score.map(BaseScore::value),
        fixed_version: denial.fixed_version.clone(),
        signature: denial
            .signature
            .as_ref()
            .map(|shortfall| shortfall.as_str().to_owned()),
        signature_signer: signer.map(|(identity, _)| identity.to_owned()),
        signature_signer_issuer: signer.and_then(|(_, issuer)| issuer.map(str::to_owned)),
        signature_trusted_by: denial.trusted_by.clone(),
        signature_algorithm: denial
            .signature
            .as_ref()
            .and_then(SignatureShortfall::algorithm)
            .map(str::to_owned),
        age_counted_from: denial.age_counted_from,
        provenance: denial.provenance.clone().map(Json),
        rule_kind: denial.kind.map(|kind| kind.as_str().to_owned()),
        licence: denial.licence.clone().map(Json),
        supplied: denial.supplied.clone().map(Json),
    })?;
    row["ref"] = Value::from(denial.reference.as_str());
    Ok(row)
}

/// None for a reason only a newer version knows, or that this one never keeps.
fn verdict_of(key: VerdictKey, row: VerdictRow) -> Result<Option<Verdict>, VerdictCacheError> {
    let denial = match (&row.denial_ref, row.denial) {
        (Some(reference), Some(Json(denial))) => Some(denial_from(reference, denial)),
        (Some(_), None) => return Err(malformed("a verdict naming a denial never kept")),
        (None, _) => None,
    };
    match (row.state.as_str(), row.reason, denial) {
        ("compliant", None, None) => Ok(Some(Verdict::Compliant { key })),
        ("non_compliant", None, Some(denial)) => Ok(Some(Verdict::NonCompliant {
            key,
            denial: Box::new(denial),
        })),
        ("unevaluable", Some(reason), None) => {
            Ok(reason_of(&reason).map(|reason| Verdict::Unevaluable { key, reason }))
        }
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
        UnevaluableReason::CompositionUnknown => "composition_unknown_allowed",
        UnevaluableReason::CompositionNotRecorded => "composition_not_recorded",
        UnevaluableReason::FindingsNotMatched => "findings_not_matched",
        UnevaluableReason::AttachmentsNotRead => "attachments_not_read",
        UnevaluableReason::CompositionGivenUp => "composition_given_up",
        UnevaluableReason::MatchingGivenUp => "matching_given_up",
        UnevaluableReason::CompositionPartial => "composition_partial",
        UnevaluableReason::ProvenanceUnverifiable => "provenance_unverifiable",
        UnevaluableReason::PolicyInputsUnavailable => "policy_inputs_unavailable",
    }
}

fn reason_of(text: &str) -> Option<UnevaluableReason> {
    match text {
        "composition_unknown_allowed" => Some(UnevaluableReason::CompositionUnknown),
        "composition_partial" => Some(UnevaluableReason::CompositionPartial),
        "provenance_unverifiable" => Some(UnevaluableReason::ProvenanceUnverifiable),
        "policy_inputs_unavailable" => Some(UnevaluableReason::PolicyInputsUnavailable),
        _ => None,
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
        r#"SELECT rule, rule_author, rule_modified_at, advisory, component, path, authority,
                  repository, artefact_digest, advisory_set_version, severity, score,
                  fixed_version, signature, signature_signer, signature_signer_issuer,
                  signature_trusted_by, signature_algorithm,
                  provenance AS "provenance: Json<ProvenanceShortfall>", age_counted_from,
                  rule_kind, licence AS "licence: Json<LicenceShortfall>", severity_stated,
                  score_stated, supplied AS "supplied: Json<SupplyStanding>", version_compared
           FROM denial WHERE ref = $1"#,
        reference,
    )
    .fetch_optional(pool)
    .await
    .map_err(unavailable)?;
    Ok(row.map(|row| denial_from(reference, row)))
}

fn denial_from(reference: &str, row: DenialRow) -> Denial {
    Denial {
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
        is_severity_stated: row.severity_stated,
        is_score_stated: row.score_stated,
        is_version_compared: row.version_compared,
        score: row.score.and_then(BaseScore::new),
        fixed_version: row.fixed_version,
        signature: row.signature.as_deref().and_then(|stated| {
            SignatureShortfall::from_stated(
                stated,
                row.signature_signer.clone(),
                row.signature_signer_issuer.clone(),
                row.signature_algorithm.clone(),
            )
        }),
        trusted_by: row.signature_trusted_by,
        age_counted_from: row.age_counted_from,
        provenance: row.provenance.map(|Json(shortfall)| shortfall),
        kind: row.rule_kind.as_deref().and_then(RefusalKind::from_kept),
        licence: row.licence.map(|Json(shortfall)| shortfall),
        supplied: row.supplied.map(|Json(supplied)| supplied),
    }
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
