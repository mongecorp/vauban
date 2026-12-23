use crate::contract::{HeldUnder, ReadModelError, SignatureStandings, StandingUnderTrust};

use super::port::{KeptSignatureStandings, RepositoryNames};

/// How an artefact's signatures stand where it is held, naming the repository whose trust judged
/// them.
pub struct StandingsUnderTrust<K, N> {
    pub kept: K,
    pub names: N,
}

impl<K: KeptSignatureStandings, N: RepositoryNames> SignatureStandings
    for StandingsUnderTrust<K, N>
{
    async fn standing(&self, held: &HeldUnder) -> Result<StandingUnderTrust, ReadModelError> {
        let standing = self.kept.kept_standing(held).await?;
        let trusted_by = self
            .names
            .name_of(held.authority)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "a signature refusal names no repository: its name cannot be read");
                None
            });
        Ok(StandingUnderTrust {
            standing,
            trusted_by,
        })
    }
}
