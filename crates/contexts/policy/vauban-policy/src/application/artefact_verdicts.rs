//! An artefact's verdict in each repository the caller may read, as a pull there would meet it.

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_registry::contract::{ArtefactPlacements, PlacementsError};
use vauban_storage::contract::Digest;

use super::JudgingError;
use super::port::ForeseeVerdict;
use crate::domain::{Decision, Verdict};

#[derive(Debug, thiserror::Error)]
pub enum ArtefactVerdictsError {
    #[error(transparent)]
    Placements(#[from] PlacementsError),
    #[error(transparent)]
    Judging(#[from] JudgingError),
}

/// The verdict a pull from `repository` would meet, and what that pull would decide of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryVerdict {
    pub repository: String,
    pub verdict: Verdict,
    pub decision: Decision,
}

/// One verdict per repository the caller may read that holds the artefact; none alike when it
/// may read none of them and when none holds it.
pub async fn artefact_verdicts(
    placements: &impl ArtefactPlacements,
    judging: &impl ForeseeVerdict,
    caller: &Caller,
    digest: &Digest,
    now: OffsetDateTime,
) -> Result<Option<Vec<RepositoryVerdict>>, ArtefactVerdictsError> {
    let readable = placements.readable(caller, digest).await?;
    if readable.is_empty() {
        return Ok(None);
    }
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
        let decision = verdict.clone().decision();
        verdicts.push(RepositoryVerdict {
            repository: placement.repository,
            verdict,
            decision,
        });
    }
    Ok(Some(verdicts))
}
