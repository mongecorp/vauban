use time::OffsetDateTime;
use uuid::Uuid;
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditError, AuditEvent, Authorisation, AuthorisationError, Decision,
    Outcome, PrincipalId, Resource,
};

use vauban_intel::contract::{AdvisoryRecords, FindingsUnavailable, NamedRecord};

use super::port::{LapseWaivers, WaiverRegister, Waivers, WaiversError};
use crate::domain::{InvalidWaiver, NamedAdvisory, Waiver, WaiverRequest, named_whole};

#[derive(Debug, thiserror::Error)]
pub enum WaiverError {
    #[error("the principal may not waive in that repository")]
    Refused,
    #[error(transparent)]
    Invalid(#[from] InvalidWaiver),
    #[error(transparent)]
    Waivers(#[from] WaiversError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
    #[error(transparent)]
    Audit(#[from] AuditError),
    #[error(transparent)]
    Advisories(#[from] FindingsUnavailable),
}

/// Grants a waiver on the repository's authority, audited either way, for the records its advisory
/// names; the granted waiver's id.
pub async fn grant_waiver(
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    waivers: &impl Waivers,
    advisories: &impl AdvisoryRecords,
    actor: PrincipalId,
    request: WaiverRequest,
    now: OffsetDateTime,
) -> Result<Uuid, WaiverError> {
    let decision = decide(authorisation, audit, actor, request.authority).await?;
    let records = advisories.named(&request.advisory).await?;
    named_whole(&request.advisory, &named_advisories(&records))?;
    let records = records.into_iter().map(|record| record.id).collect();
    let waiver = Waiver::grant(request, now)?.naming(records)?;
    waivers.keep(&waiver, actor).await?;
    record(audit, &decision, AuditCode::WaiverGranted, waiver.id).await?;
    Ok(waiver.id)
}

/// Revokes a waiver in force on the authority of the repository that granted it.
pub async fn revoke_waiver(
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    waivers: &impl Waivers,
    actor: PrincipalId,
    waiver: Uuid,
    authority: Uuid,
    now: OffsetDateTime,
) -> Result<(), WaiverError> {
    let decision = decide(authorisation, audit, actor, authority).await?;
    waivers.revoke(waiver, actor, now).await?;
    record(audit, &decision, AuditCode::WaiverRevoked, waiver).await?;
    Ok(())
}

/// Takes out every waiver expired by `now`, each audited as the system deciding now, on the
/// authority of the waiver's own expiry.
pub async fn lapse_waivers(
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    waivers: &impl Waivers,
    now: OffsetDateTime,
) -> Result<Vec<Waiver>, WaiverError> {
    let lapsed = waivers.lapse(now).await?;
    for waiver in &lapsed {
        let resource = Resource::repository(waiver.authority);
        let decision = authorisation
            .check(PrincipalId::SYSTEM, Action::Waive, resource)
            .await?;
        record(audit, &decision, AuditCode::WaiverExpired, waiver.id).await?;
    }
    Ok(lapsed)
}

/// [`lapse_waivers`] behind its in-port, for the expiry `work` is handed.
pub struct WaiverLapsing<Z, A, W> {
    pub authorisation: Z,
    pub audit: A,
    pub waivers: W,
}

impl<Z: Authorisation, A: Audit, W: Waivers + WaiverRegister> LapseWaivers
    for WaiverLapsing<Z, A, W>
{
    async fn lapse(&self, reached: Uuid, now: OffsetDateTime) -> Result<bool, WaiverError> {
        lapse_waivers(&self.authorisation, &self.audit, &self.waivers, now).await?;
        let registered = self.waivers.registered(reached).await?;
        Ok(registered.is_none_or(|kept| kept.ended.is_some()))
    }
}

/// The waivers in force that lapse within [`Waiver::NOTICE`] of `now`.
pub async fn expiring_waivers(
    waivers: &impl Waivers,
    now: OffsetDateTime,
) -> Result<Vec<Waiver>, WaiverError> {
    Ok(waivers.expiring_within(now, Waiver::NOTICE).await?)
}

async fn decide(
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    actor: PrincipalId,
    authority: Uuid,
) -> Result<Decision, WaiverError> {
    let decision = authorisation
        .check(actor, Action::Waive, Resource::repository(authority))
        .await?;
    if decision.outcome() == Outcome::Denied {
        let refused = AuditEvent {
            code: AuditCode::WaiverRefused,
            artefact: None,
            principal: None,
            waiver: None,
            token: None,
            package: None,
            tag: None,
            version: None,
        };
        audit.record(&decision, refused).await?;
        return Err(WaiverError::Refused);
    }
    Ok(decision)
}

async fn record(
    audit: &impl Audit,
    decision: &Decision,
    code: AuditCode,
    waiver: Uuid,
) -> Result<(), AuditError> {
    let event = AuditEvent {
        code,
        artefact: None,
        principal: None,
        waiver: Some(waiver),
        token: None,
        package: None,
        tag: None,
        version: None,
    };
    audit.record(decision, event).await
}

/// The records an advisory id names, as the domain reads them.
pub(super) fn named_advisories(records: &[NamedRecord]) -> Vec<NamedAdvisory> {
    records
        .iter()
        .map(|record| NamedAdvisory {
            record: record.id.clone(),
            aliases: record.aliases.clone(),
        })
        .collect()
}
