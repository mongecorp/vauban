//! An artefact's verdict in each repository the caller may read, as a pull there would meet it.

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_intel::contract::{ArtefactFindings, FindingsUnavailable, PublishedFinding};
use vauban_policy_contract::PullDecision;
use vauban_registry::contract::{ArtefactPlacements, PlacementsError};
use vauban_storage::contract::Digest;

use super::JudgingError;
use super::port::ForeseeVerdict;
use super::pull_enforcement::pull_decision;
use crate::domain::Verdict;

#[derive(Debug, thiserror::Error)]
pub enum ArtefactVerdictsError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Judging(#[from] JudgingError),
    #[error(transparent)]
    Findings(#[from] FindingsUnavailable),
}

/// The verdict a pull from `repository` would meet, and what that pull would decide of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryVerdict {
    pub repository: String,
    pub verdict: Verdict,
    /// Decided as a pull decides it, so the two never disagree on what fails open.
    pub decision: PullDecision,
    /// The findings it was judged on.
    pub findings: Vec<PublishedFinding>,
}

/// One verdict per repository the caller may read that holds the artefact; none alike when it
/// may read none of them and when none holds it.
pub async fn artefact_verdicts(
    placements: &impl ArtefactPlacements,
    judging: &impl ForeseeVerdict,
    findings: &impl ArtefactFindings,
    caller: &Caller,
    digest: &Digest,
    now: OffsetDateTime,
) -> Result<Option<Vec<RepositoryVerdict>>, ArtefactVerdictsError> {
    let readable = placements.readable(caller, digest).await?;
    if readable.is_empty() {
        return Ok(None);
    }
    let found = findings.of(&digest.to_string()).await?;
    let mut verdicts = Vec::new();
    for placement in readable {
        let verdict = judging
            .foresee(
                &placement.repository,
                placement.authority,
                digest,
                placement.pushed_at,
                now,
            )
            .await?;
        let decision = pull_decision(Some(verdict.clone().decision()));
        verdicts.push(RepositoryVerdict {
            repository: placement.repository,
            verdict,
            decision,
            findings: found.clone(),
        });
    }
    Ok(Some(verdicts))
}
