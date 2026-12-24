use uuid::Uuid;
use vauban_composition::contract::{SuppliedSbom, SuppliedSboms};
use vauban_intel::contract::ClaimedFindings;
use vauban_provenance::contract::{HeldUnder, SignatureStanding, SignatureStandings};
use vauban_storage::contract::Digest;

use super::port::{Claiming, SignedSupply, SignedSupplyError, StandIn};
use crate::domain::{SuppliedComposition, SupplySigner};

/// The SBOMs supplied for an artefact, the trust of its repository, and what their claims hold.
pub struct TrustedSupply<S, T, C> {
    pub supplied: S,
    pub standings: T,
    pub claims: C,
}

impl<S: SuppliedSboms, T: SignatureStandings, C: ClaimedFindings> SignedSupply
    for TrustedSupply<S, T, C>
{
    async fn stand_in(
        &self,
        digest: &Digest,
        authority: Uuid,
        claiming: Claiming,
    ) -> Result<Option<StandIn>, SignedSupplyError> {
        let supplied = self
            .supplied
            .supplied(&digest.to_string())
            .await
            .map_err(unavailable)?;
        for sbom in supplied
            .into_iter()
            .filter(|sbom| names_something_inside(&sbom.claimed))
        {
            let Some(signer) = self.trusted_signer(&sbom, authority).await? else {
                continue;
            };
            if let Some(stand_in) = self.compared(sbom, signer, claiming).await? {
                return Ok(Some(stand_in));
            }
        }
        Ok(None)
    }
}

impl<S: SuppliedSboms, T: SignatureStandings, C: ClaimedFindings> TrustedSupply<S, T, C> {
    async fn trusted_signer(
        &self,
        sbom: &SuppliedSbom,
        authority: Uuid,
    ) -> Result<Option<SupplySigner>, SignedSupplyError> {
        let held = HeldUnder {
            artefact: sbom.sbom_digest.clone(),
            authority,
        };
        let standing = self.standings.standing(&held).await.map_err(unavailable)?;
        Ok(match standing.standing {
            SignatureStanding::Trusted {
                identity, issuer, ..
            } => Some(SupplySigner::Identity { identity, issuer }),
            SignatureStanding::TrustedKey { fingerprint } => {
                Some(SupplySigner::Key { fingerprint })
            }
            SignatureStanding::Untrusted(_) => None,
        })
    }

    /// What `sbom`'s claims hold, unless one must be compared and none is.
    async fn compared(
        &self,
        sbom: SuppliedSbom,
        signer: SupplySigner,
        claiming: Claiming,
    ) -> Result<Option<StandIn>, SignedSupplyError> {
        let claimed = self
            .claims
            .findings_claimed(&sbom.claimed)
            .await
            .map_err(unavailable)?;
        let components = sbom.claimed.len() as u64;
        let uncompared = claimed.uncompared.len() as u64;
        if claiming == Claiming::SomethingCompared && uncompared >= components {
            return Ok(None);
        }
        Ok(Some(StandIn {
            supplied: SuppliedComposition {
                sbom: sbom.sbom_digest,
                signer,
                components,
                uncompared,
            },
            findings: claimed.findings,
            advisory_set: claimed.advisory_set,
        }))
    }
}

/// Whether an SBOM claims a component beside the chart it may be of, which an SBOM often names too.
fn names_something_inside(claimed: &[String]) -> bool {
    match claimed {
        [] => false,
        [alone] => !alone.starts_with("pkg:helm/"),
        _ => true,
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> SignedSupplyError {
    SignedSupplyError::Unavailable(Box::new(error))
}
