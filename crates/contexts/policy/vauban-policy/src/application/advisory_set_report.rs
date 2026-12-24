use vauban_identity_contract::Caller;
use vauban_intel::contract::{AdvisorySetChanges, AdvisorySetUnavailable, ChangedAdvisory};

use super::port::{
    DenialAccess, DenialAccessError, Denials, DenialsError, Reevaluations, ReevaluationsError,
};
use crate::domain::Denial;

/// What an advisory set changed, and the released artefacts the caller may read that became
/// non-compliant under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisorySetReport {
    pub advisory_set: i64,
    pub previous: i64,
    pub changed: Vec<ChangedAdvisory>,
    pub changed_count: u64,
    pub became_non_compliant: Vec<BecameNonCompliantArtefact>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BecameNonCompliantArtefact {
    pub repository: String,
    pub artefact_digest: String,
    pub denial: Denial,
}

#[derive(Debug, thiserror::Error)]
pub enum AdvisorySetReportError {
    #[error(transparent)]
    Changes(#[from] AdvisorySetUnavailable),
    #[error(transparent)]
    Reevaluations(#[from] ReevaluationsError),
    #[error(transparent)]
    Denials(#[from] DenialsError),
    #[error(transparent)]
    Access(#[from] DenialAccessError),
    #[error("the set names denial `{0}`, which is not kept")]
    DenialNotKept(String),
}

/// `None` for an advisory set never committed.
pub async fn report_advisory_set(
    changes: &impl AdvisorySetChanges,
    reevaluations: &impl Reevaluations,
    denials: &impl Denials,
    access: &impl DenialAccess,
    caller: &Caller,
    version: i64,
) -> Result<Option<AdvisorySetReport>, AdvisorySetReportError> {
    let Some(set) = changes.of(version).await? else {
        return Ok(None);
    };
    let mut became_non_compliant = Vec::new();
    for became in reevaluations.became_under(version).await? {
        if !access.may_read(caller, Some(became.authority)).await? {
            continue;
        }
        let reference = became.denial.as_str();
        let denial = denials
            .find(reference)
            .await?
            .ok_or_else(|| AdvisorySetReportError::DenialNotKept(reference.to_owned()))?;
        became_non_compliant.push(BecameNonCompliantArtefact {
            repository: became.repository,
            artefact_digest: became.artefact_digest,
            denial,
        });
    }
    Ok(Some(AdvisorySetReport {
        advisory_set: version,
        previous: set.previous,
        changed: set.changed,
        changed_count: set.changed_count,
        became_non_compliant,
    }))
}
