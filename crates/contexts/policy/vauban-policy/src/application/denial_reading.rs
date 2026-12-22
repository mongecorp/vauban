use vauban_identity_contract::Caller;
use vauban_storage::contract::Digest;

use super::port::{
    DenialAccess, DenialAccessError, Denials, DenialsError, VerdictCache, VerdictCacheError,
    VerdictKeys, VerdictKeysError,
};
use crate::domain::{Denial, DenialRef, Judged, Verdict};

#[derive(Debug, thiserror::Error)]
pub enum ReadDenialError {
    #[error(transparent)]
    Denials(#[from] DenialsError),
    #[error(transparent)]
    Access(#[from] DenialAccessError),
    #[error(transparent)]
    Keys(#[from] VerdictKeysError),
    #[error(transparent)]
    Cache(#[from] VerdictCacheError),
}

/// A denial as it reads now: the refusal, whether it still stands, and the waiver its reader may
/// grant of its finding.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadDenial {
    pub denial: Denial,
    /// `None` for a denial kept before it named a digest it was judged on.
    pub standing: Option<Standing>,
    pub waivable: Option<WaivableFinding>,
}

/// The finding behind a refusal, in the repository it was refused in: what a waiver of it names.
#[derive(Debug, Clone, PartialEq)]
pub struct WaivableFinding {
    pub advisory: String,
    pub artefact: String,
    pub component: String,
    pub repository: String,
}

/// Whether the refusal is still what the artefact's current verdict says.
#[derive(Debug, Clone, PartialEq)]
pub enum Standing {
    /// Still refused by the same rule for the same finding, under the verdict it now stands on.
    Stands(CurrentVerdict),
    Superseded(CurrentVerdict),
    /// No verdict is cached for the artefact now, and reading never judges one.
    Unknown,
}

/// The artefact's verdict in the denial's repository as it stands now, and the advisory set it
/// stands on.
#[derive(Debug, Clone, PartialEq)]
pub struct CurrentVerdict {
    pub outcome: CurrentOutcome,
    pub advisory_set: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CurrentOutcome {
    Compliant,
    NonCompliant(DenialRef),
    Unevaluable,
}

/// The denial under `reference`, for a caller who may read it; nothing otherwise, exactly as for a
/// reference never minted, so a refusal's existence is never revealed.
pub async fn read_denial(
    denials: &impl Denials,
    access: &impl DenialAccess,
    keys: &impl VerdictKeys,
    cache: &impl VerdictCache,
    caller: &Caller,
    reference: &str,
) -> Result<Option<ReadDenial>, ReadDenialError> {
    let Some(denial) = denials.find(reference).await? else {
        return Ok(None);
    };
    if !access.may_read(caller, denial.authority).await? {
        return Ok(None);
    }
    let standing = match &denial.judged {
        Some(judged) => standing(keys, cache, &denial, judged).await?,
        None => None,
    };
    let waivable = waivable(access, caller, &denial).await?;
    Ok(Some(ReadDenial {
        denial,
        standing,
        waivable,
    }))
}

/// The finding the caller may waive, asked only of a denial that names one.
async fn waivable(
    access: &impl DenialAccess,
    caller: &Caller,
    denial: &Denial,
) -> Result<Option<WaivableFinding>, ReadDenialError> {
    let (Some(advisory), Some(component), Some(judged), Some(authority)) = (
        &denial.advisory,
        &denial.component,
        &denial.judged,
        denial.authority,
    ) else {
        return Ok(None);
    };
    if !access.may_waive(caller, authority).await? {
        return Ok(None);
    }
    Ok(Some(WaivableFinding {
        advisory: advisory.clone(),
        artefact: judged.artefact.clone(),
        component: component.clone(),
        repository: judged.repository.clone(),
    }))
}

async fn standing(
    keys: &impl VerdictKeys,
    cache: &impl VerdictCache,
    denied: &Denial,
    judged: &Judged,
) -> Result<Option<Standing>, ReadDenialError> {
    let Ok(digest) = judged.artefact.parse::<Digest>() else {
        return Ok(None);
    };
    let authority = denied.authority.unwrap_or_default();
    let key = keys.current(&judged.repository, authority, &digest).await?;
    let advisory_set = key.advisory_set_version;
    let Some(current) = cache.find(&key).await? else {
        return Ok(Some(Standing::Unknown));
    };
    let is_the_same_refusal = matches!(&current, Verdict::NonCompliant { denial, .. }
        if is_refused_alike(denial, denied));
    let outcome = match current {
        Verdict::NonCompliant { denial, .. } => CurrentOutcome::NonCompliant(denial.reference),
        Verdict::Compliant { .. } => CurrentOutcome::Compliant,
        Verdict::Unevaluable { .. } => CurrentOutcome::Unevaluable,
    };
    let current = CurrentVerdict {
        outcome,
        advisory_set,
    };
    if is_the_same_refusal {
        return Ok(Some(Standing::Stands(current)));
    }
    Ok(Some(Standing::Superseded(current)))
}

/// Whether `current` refuses by the same rule for the same finding as `denied`.
fn is_refused_alike(current: &Denial, denied: &Denial) -> bool {
    current.reference == denied.reference
        || (current.rule == denied.rule
            && current.advisory == denied.advisory
            && current.component == denied.component)
}
