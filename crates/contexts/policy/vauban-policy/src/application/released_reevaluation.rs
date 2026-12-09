use time::OffsetDateTime;
use uuid::Uuid;
use vauban_storage::contract::Digest;

use super::port::{BecameNonCompliant, JudgeArtefact, Reevaluations, ReevaluationsError};
use crate::domain::Verdict;

/// A released artefact whose findings a sync changed, as its repository holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasedArtefact {
    pub repository: String,
    pub authority: Uuid,
    pub digest: Digest,
    pub pushed_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reevaluated {
    /// Those whose inputs could not be read: judged on demand later, and not in the set.
    pub unjudged: Vec<ReleasedArtefact>,
}

/// Judges each released artefact now, and keeps those that became non-compliant: refused now,
/// where the latest earlier verdict did not refuse it.
pub async fn reevaluate_released(
    judging: &impl JudgeArtefact,
    reevaluations: &impl Reevaluations,
    released: &[ReleasedArtefact],
    now: OffsetDateTime,
) -> Result<Reevaluated, ReevaluationsError> {
    let mut unjudged = Vec::new();
    for artefact in released {
        let judged = judging
            .judge(
                &artefact.repository,
                artefact.authority,
                &artefact.digest,
                artefact.pushed_at,
                now,
            )
            .await;
        let Ok(verdict) = judged else {
            unjudged.push(artefact.clone());
            continue;
        };
        let Verdict::NonCompliant { key, denial } = verdict else {
            continue;
        };
        let was_non_compliant = reevaluations
            .was_non_compliant_before(
                &key.repository,
                &key.artefact_digest,
                key.advisory_set_version,
            )
            .await?;
        if was_non_compliant == Some(false) {
            reevaluations
                .became_non_compliant(&BecameNonCompliant {
                    advisory_set: key.advisory_set_version,
                    repository: key.repository,
                    artefact_digest: key.artefact_digest,
                    authority: artefact.authority,
                    denial: denial.reference,
                })
                .await?;
        }
    }
    Ok(Reevaluated { unjudged })
}
