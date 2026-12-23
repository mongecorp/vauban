use std::time::SystemTime;

use vauban_identity_contract::{Audit, Authorisation, PrincipalId};

use super::passkey_enrolment::enrol_answered_passkey;
use super::recovery_codes::issue_first_recovery_codes;
use super::{
    OwnCredentials, PasskeyCeremonies, PasskeyCeremony, PasskeyEnrolmentError, Passkeys,
    RecoveryCodes, TotpEnrolmentError, TotpFactors, confirm_totp_enrolment, held_factor_kinds,
};
use crate::domain::{RecoveryCode, RegisterPublicKeyCredential, TotpKeyring};

/// The passkey a principal enrolled, and the recovery codes issued with its first factor.
pub struct EnrolledPasskey {
    pub id: uuid::Uuid,
    pub recovery_codes: Option<Vec<RecoveryCode>>,
}

/// Enrols the principal's awaiting TOTP factor with its first code; answers the recovery codes
/// issued when it is the first factor the principal holds.
#[allow(clippy::too_many_arguments)]
pub async fn confirm_own_totp_enrolment(
    factors: &impl TotpFactors,
    passkeys: &impl Passkeys,
    codes: &impl RecoveryCodes,
    keyring: &TotpKeyring,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    principal: PrincipalId,
    factor: uuid::Uuid,
    code: &str,
    now: SystemTime,
) -> Result<Option<Vec<RecoveryCode>>, TotpEnrolmentError> {
    let held = held_factor_kinds(factors, passkeys, principal).await?;
    confirm_totp_enrolment(factors, keyring, own, principal, factor, code, now).await?;
    if held.holds_any() {
        return Ok(None);
    }
    Ok(Some(
        issue_first_recovery_codes(codes, own, principal).await?,
    ))
}

/// Enrols for the principal the passkey that answers its session's registration in flight, with
/// recovery codes when it is the first factor the principal holds.
pub async fn finish_own_passkey_enrolment(
    ceremony: PasskeyCeremony<'_, impl PasskeyCeremonies>,
    factors: &impl TotpFactors,
    passkeys: &impl Passkeys,
    codes: &impl RecoveryCodes,
    own: OwnCredentials<'_, impl Authorisation, impl Audit>,
    principal: PrincipalId,
    credential: &RegisterPublicKeyCredential,
) -> Result<EnrolledPasskey, PasskeyEnrolmentError> {
    let held = held_factor_kinds(factors, passkeys, principal).await?;
    let id = enrol_answered_passkey(ceremony, passkeys, own, principal, credential).await?;
    let recovery_codes = if held.holds_any() {
        None
    } else {
        Some(issue_first_recovery_codes(codes, own, principal).await?)
    };
    Ok(EnrolledPasskey { id, recovery_codes })
}
