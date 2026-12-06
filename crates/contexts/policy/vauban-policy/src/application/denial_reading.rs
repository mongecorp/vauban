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

/// A denial as it reads now: the refusal, and whether it still stands.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadDenial {
    pub denial: Denial,
    /// `None` for a denial kept before it named a digest it was judged on.
    pub standing: Option<Standing>,
}

/// Whether the refusal is still what the artefact's current verdict says (UX §5.5).
#[derive(Debug, Clone, PartialEq)]
pub enum Standing {
    Stands,
    Superseded(CurrentVerdict),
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
    /// Not judged again since its inputs changed, so a pull is served unevaluated.
    Unjudged,
}

/// The denial under `reference`, for a caller who may read it; nothing otherwise, exactly as for a
/// reference never minted, so a refusal's existence is never revealed (D-41).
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
        Some(judged) => standing(keys, cache, &denial.reference, judged).await?,
        None => None,
    };
    Ok(Some(ReadDenial { denial, standing }))
}

async fn standing(
    keys: &impl VerdictKeys,
    cache: &impl VerdictCache,
    reference: &DenialRef,
    judged: &Judged,
) -> Result<Option<Standing>, ReadDenialError> {
    let Ok(digest) = judged.artefact.parse::<Digest>() else {
        return Ok(None);
    };
    let key = keys.current(&judged.repository, &digest).await?;
    let advisory_set = key.advisory_set_version;
    let outcome = match cache.find(&key).await? {
        Some(Verdict::NonCompliant { denial, .. }) if denial.reference == *reference => {
            return Ok(Some(Standing::Stands));
        }
        Some(Verdict::NonCompliant { denial, .. }) => {
            CurrentOutcome::NonCompliant(denial.reference)
        }
        Some(Verdict::Compliant { .. }) => CurrentOutcome::Compliant,
        Some(Verdict::Unevaluable { .. }) => CurrentOutcome::Unevaluable,
        None => CurrentOutcome::Unjudged,
    };
    Ok(Some(Standing::Superseded(CurrentVerdict {
        outcome,
        advisory_set,
    })))
}
