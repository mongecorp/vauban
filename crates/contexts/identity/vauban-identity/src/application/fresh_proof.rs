use std::time::{Duration, SystemTime};

use vauban_identity_contract::PrincipalId;

use super::second_step::is_proven_by_totp;
use super::{HeldSession, IdentityStoreError, Passkeys, SignInThrottle, TotpFactors};
use crate::domain::{NAME_POLICY, SECOND_STEP_FRESHNESS, ThrottleKey, TotpKeyring};

/// What a request offers as a fresh proof of the principal's second factor.
pub struct FreshProof<'a> {
    pub totp_code: Option<&'a str>,
    pub now: SystemTime,
}

/// Where a fresh proof of the second factor is checked: the principal's factors, the keyring
/// that opens its TOTP secrets, and the throttle of the second step.
pub struct FreshProofCheck<'a, F, P, T> {
    pub factors: &'a F,
    pub passkeys: &'a P,
    pub keyring: &'a TotpKeyring,
    pub throttle: &'a T,
}

/// Which kinds of second factor a principal holds, and so what can prove it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeldFactorKinds {
    pub totp: bool,
    pub passkey: bool,
}

impl HeldFactorKinds {
    pub fn holds_any(&self) -> bool {
        self.totp || self.passkey
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProofError {
    /// The principal holds these factors, and nothing offered proves one now.
    #[error("a fresh proof of the second factor is required")]
    Required(HeldFactorKinds),
    #[error("too many attempts; try again in {} seconds", .0.as_secs())]
    Throttled(Duration),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
}

impl<F: TotpFactors, P: Passkeys, T: SignInThrottle> FreshProofCheck<'_, F, P, T> {
    /// Passes a principal holding no factor, a session whose second step is fresh, or a
    /// current code of one of its TOTP factors, used up as at sign-in.
    pub(super) async fn require(
        &self,
        session: &HeldSession,
        proof: FreshProof<'_>,
    ) -> Result<(), ProofError> {
        let principal = session.principal.id;
        let held = self.held_by(principal).await?;
        if !held.holds_any() {
            return Ok(());
        }
        if session
            .second_step_age
            .is_some_and(|age| age < SECOND_STEP_FRESHNESS)
        {
            return Ok(());
        }
        let Some(code) = proof.totp_code else {
            return Err(ProofError::Required(held));
        };
        let key = ThrottleKey::for_second_step_of(principal.as_uuid());
        if let Some(wait) = self.throttle.attempt(&key, &NAME_POLICY).await? {
            return Err(ProofError::Throttled(wait));
        }
        if !is_proven_by_totp(self.factors, self.keyring, principal, code, proof.now).await? {
            return Err(ProofError::Required(held));
        }
        self.throttle.forgive(&key).await?;
        Ok(())
    }

    async fn held_by(&self, principal: PrincipalId) -> Result<HeldFactorKinds, IdentityStoreError> {
        held_factor_kinds(self.factors, self.passkeys, principal).await
    }
}

/// Which kinds of second factor the principal holds.
pub async fn held_factor_kinds(
    factors: &impl TotpFactors,
    passkeys: &impl Passkeys,
    principal: PrincipalId,
) -> Result<HeldFactorKinds, IdentityStoreError> {
    Ok(HeldFactorKinds {
        totp: !factors.enrolled(principal).await?.is_empty(),
        passkey: !passkeys.enrolled(principal).await?.is_empty(),
    })
}
