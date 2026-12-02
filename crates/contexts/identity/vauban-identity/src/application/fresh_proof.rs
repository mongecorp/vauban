use std::time::{Duration, SystemTime};

use super::second_step::is_proven_by_totp;
use super::{HeldSession, IdentityStoreError, SignInThrottle, TotpFactors};
use crate::domain::{NAME_POLICY, SECOND_STEP_FRESHNESS, ThrottleKey, TotpKeyring};

/// What a request offers as a fresh proof of the principal's second factor.
pub struct FreshProof<'a> {
    pub totp_code: Option<&'a str>,
    pub now: SystemTime,
}

/// Where a fresh proof of the second factor is checked: the principal's factors, the keyring
/// that opens them, and the throttle of the second step.
pub struct FreshProofCheck<'a, F, T> {
    pub factors: &'a F,
    pub keyring: &'a TotpKeyring,
    pub throttle: &'a T,
}

#[derive(Debug, thiserror::Error)]
pub enum ProofError {
    /// The principal holds a factor, and nothing offered proves it now.
    #[error("a fresh proof of the second factor is required")]
    Required,
    #[error("too many attempts; try again in {} seconds", .0.as_secs())]
    Throttled(Duration),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
}

impl<F: TotpFactors, T: SignInThrottle> FreshProofCheck<'_, F, T> {
    /// Passes a principal holding no factor, a session whose second step is fresh, or a
    /// current code of one of its factors, used up as at sign-in.
    pub(super) async fn require(
        &self,
        session: &HeldSession,
        proof: FreshProof<'_>,
    ) -> Result<(), ProofError> {
        let principal = session.principal.id;
        if self.factors.enrolled(principal).await?.is_empty() {
            return Ok(());
        }
        if session
            .second_step_age
            .is_some_and(|age| age < SECOND_STEP_FRESHNESS)
        {
            return Ok(());
        }
        let Some(code) = proof.totp_code else {
            return Err(ProofError::Required);
        };
        let key = ThrottleKey::for_second_step_of(principal.as_uuid());
        if let Some(wait) = self.throttle.attempt(&key, &NAME_POLICY).await? {
            return Err(ProofError::Throttled(wait));
        }
        if !is_proven_by_totp(self.factors, self.keyring, principal, code, proof.now).await? {
            return Err(ProofError::Required);
        }
        self.throttle.forgive(&key).await?;
        Ok(())
    }
}
