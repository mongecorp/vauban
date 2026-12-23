use std::time::Duration;

use vauban_identity_contract::PrincipalId;

use super::{
    EnrolledTotp, Enrolment, EnrolmentOutcome, HeldPasskey, HeldPasskeyCeremony,
    HeldPendingSession, IdentityStoreError, PasskeyCeremonies, PasskeyCeremonyKind, Passkeys,
    PendingSessions, RecoveryCodes, SecondFactorPolicy, TotpFactors,
};
use crate::domain::{
    FactorName, Passkey, RecoveryCodeHash, SealedTotpSecret, SessionHash, TimeStep,
};

/// An install where no principal holds a second factor, so no session is ever pending one.
pub struct NoSecondFactors;

impl PendingSessions for NoSecondFactors {
    async fn open(&self, _: &SessionHash, _: PrincipalId) -> Result<(), IdentityStoreError> {
        Err(IdentityStoreError(
            "no session is pending where no second factor is kept".to_owned(),
        ))
    }

    async fn find(
        &self,
        _: &SessionHash,
    ) -> Result<Option<HeldPendingSession>, IdentityStoreError> {
        Ok(None)
    }

    async fn close(&self, _: &SessionHash) -> Result<(), IdentityStoreError> {
        Ok(())
    }

    async fn close_older_than(&self, _: Duration) -> Result<u64, IdentityStoreError> {
        Ok(0)
    }
}

impl TotpFactors for NoSecondFactors {
    async fn await_confirmation(
        &self,
        _: PrincipalId,
        _: uuid::Uuid,
        _: &SealedTotpSecret,
    ) -> Result<(), IdentityStoreError> {
        Err(IdentityStoreError("no second factor is kept".to_owned()))
    }

    async fn awaiting(
        &self,
        _: PrincipalId,
        _: uuid::Uuid,
    ) -> Result<Option<SealedTotpSecret>, IdentityStoreError> {
        Ok(None)
    }

    async fn confirm(
        &self,
        _: &Enrolment<'_>,
        _: TimeStep,
    ) -> Result<EnrolmentOutcome, IdentityStoreError> {
        Ok(EnrolmentOutcome::Refused)
    }

    async fn enrolled(&self, _: PrincipalId) -> Result<Vec<EnrolledTotp>, IdentityStoreError> {
        Ok(Vec::new())
    }

    async fn use_step(&self, _: uuid::Uuid, _: TimeStep) -> Result<bool, IdentityStoreError> {
        Ok(false)
    }

    async fn remove(&self, _: PrincipalId, _: uuid::Uuid) -> Result<bool, IdentityStoreError> {
        Ok(false)
    }

    async fn rename(
        &self,
        _: PrincipalId,
        _: uuid::Uuid,
        _: &FactorName,
    ) -> Result<bool, IdentityStoreError> {
        Ok(false)
    }

    async fn sealed_under_another_key(
        &self,
        _: &str,
    ) -> Result<Vec<(uuid::Uuid, SealedTotpSecret)>, IdentityStoreError> {
        Ok(Vec::new())
    }

    async fn reseal(
        &self,
        _: uuid::Uuid,
        _: &SealedTotpSecret,
        _: &SealedTotpSecret,
    ) -> Result<bool, IdentityStoreError> {
        Ok(false)
    }
}

impl RecoveryCodes for NoSecondFactors {
    async fn replace(
        &self,
        _: PrincipalId,
        _: &[RecoveryCodeHash],
    ) -> Result<(), IdentityStoreError> {
        Err(IdentityStoreError("no second factor is kept".to_owned()))
    }

    async fn left(&self, _: PrincipalId) -> Result<u64, IdentityStoreError> {
        Ok(0)
    }

    async fn take(&self, _: PrincipalId, _: &RecoveryCodeHash) -> Result<bool, IdentityStoreError> {
        Ok(false)
    }
}

impl Passkeys for NoSecondFactors {
    async fn enrolled(&self, _: PrincipalId) -> Result<Vec<HeldPasskey>, IdentityStoreError> {
        Ok(Vec::new())
    }

    async fn add(
        &self,
        _: &Enrolment<'_>,
        _: &Passkey,
    ) -> Result<EnrolmentOutcome, IdentityStoreError> {
        Err(IdentityStoreError("no second factor is kept".to_owned()))
    }

    async fn record_use(
        &self,
        _: uuid::Uuid,
        _: &Passkey,
        _: u32,
    ) -> Result<bool, IdentityStoreError> {
        Ok(false)
    }

    async fn remove(&self, _: PrincipalId, _: uuid::Uuid) -> Result<bool, IdentityStoreError> {
        Ok(false)
    }

    async fn rename(
        &self,
        _: PrincipalId,
        _: uuid::Uuid,
        _: &FactorName,
    ) -> Result<bool, IdentityStoreError> {
        Ok(false)
    }
}

impl PasskeyCeremonies for NoSecondFactors {
    async fn begin(
        &self,
        _: &SessionHash,
        _: PrincipalId,
        _: PasskeyCeremonyKind,
        _: &serde_json::Value,
    ) -> Result<(), IdentityStoreError> {
        Err(IdentityStoreError("no second factor is kept".to_owned()))
    }

    async fn take(
        &self,
        _: &SessionHash,
        _: PrincipalId,
        _: PasskeyCeremonyKind,
    ) -> Result<Option<HeldPasskeyCeremony>, IdentityStoreError> {
        Ok(None)
    }

    async fn close_older_than(&self, _: Duration) -> Result<u64, IdentityStoreError> {
        Ok(0)
    }
}

impl SecondFactorPolicy for NoSecondFactors {
    async fn is_required(&self) -> Result<bool, IdentityStoreError> {
        Ok(false)
    }
}
