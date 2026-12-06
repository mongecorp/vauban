use vauban_identity_contract::Caller;

use super::port::{DenialAccess, DenialAccessError, Denials, DenialsError};
use crate::domain::Denial;

#[derive(Debug, thiserror::Error)]
pub enum ReadDenialError {
    #[error(transparent)]
    Denials(#[from] DenialsError),
    #[error(transparent)]
    Access(#[from] DenialAccessError),
}

/// The denial under `reference`, for a caller who may read it; nothing otherwise, exactly as for a
/// reference never minted, so a refusal's existence is never revealed (D-41).
pub async fn read_denial(
    denials: &impl Denials,
    access: &impl DenialAccess,
    caller: &Caller,
    reference: &str,
) -> Result<Option<Denial>, ReadDenialError> {
    let Some(denial) = denials.find(reference).await? else {
        return Ok(None);
    };
    if !access.may_read(caller, denial.authority).await? {
        return Ok(None);
    }
    Ok(Some(denial))
}
