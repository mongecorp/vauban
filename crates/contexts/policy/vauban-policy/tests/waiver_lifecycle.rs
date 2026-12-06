use std::sync::Mutex;

use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditError, AuditEvent, Authorisation, AuthorisationError, Decision,
    Outcome, PrincipalId, Resource,
};
use vauban_policy::application::port::{Waivers, WaiversError};
use vauban_policy::application::{
    WaiverError, expiring_waivers, grant_waiver, lapse_waivers, revoke_waiver,
};
use vauban_policy::domain::{Waiver, WaiverRequest, WaiverScope};

const NOW: OffsetDateTime = datetime!(2026-12-06 12:00 UTC);
const REPOSITORY: Uuid = Uuid::from_u128(7);

struct Deciding(Outcome);

impl Authorisation for Deciding {
    async fn check(
        &self,
        actor: PrincipalId,
        action: Action,
        resource: Resource,
    ) -> Result<Decision, AuthorisationError> {
        Ok(match self.0 {
            Outcome::Permitted => Decision::permitted(actor, action, resource),
            Outcome::Denied => Decision::denied(actor, action, resource),
        })
    }
}

#[derive(Default)]
struct Recording(Mutex<Vec<(PrincipalId, AuditCode, Option<Uuid>)>>);

impl Audit for Recording {
    async fn record(&self, decision: &Decision, event: AuditEvent) -> Result<(), AuditError> {
        self.0
            .lock()
            .unwrap()
            .push((decision.actor(), event.code, event.waiver));
        Ok(())
    }
}

#[derive(Default)]
struct Register(Mutex<Vec<Waiver>>);

impl Waivers for Register {
    async fn current_version(&self) -> Result<i64, WaiversError> {
        Ok(0)
    }
    async fn keep(&self, waiver: &Waiver, _: PrincipalId) -> Result<i64, WaiversError> {
        self.0.lock().unwrap().push(waiver.clone());
        Ok(1)
    }
    async fn revoke(
        &self,
        id: Uuid,
        _: PrincipalId,
        _: OffsetDateTime,
    ) -> Result<i64, WaiversError> {
        let mut kept = self.0.lock().unwrap();
        let before = kept.len();
        kept.retain(|waiver| waiver.id != id);
        if kept.len() == before {
            return Err(WaiversError::NotLive);
        }
        Ok(2)
    }
    async fn live(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        Ok(self.0.lock().unwrap().clone())
    }
    async fn lapse(&self, now: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        let mut kept = self.0.lock().unwrap();
        let (lapsed, live) = kept.drain(..).partition(|waiver| waiver.expires_at <= now);
        *kept = live;
        Ok(lapsed)
    }
    async fn expiring_within(
        &self,
        now: OffsetDateTime,
        within: Duration,
    ) -> Result<Vec<Waiver>, WaiversError> {
        let kept = self.0.lock().unwrap();
        Ok(kept
            .iter()
            .filter(|waiver| waiver.expires_at <= now + within)
            .cloned()
            .collect())
    }
}

fn alice() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(1))
}

fn request() -> WaiverRequest {
    WaiverRequest {
        advisory: "CVE-2026-1234".to_owned(),
        scope: WaiverScope::Repository {
            repository: "team/app".to_owned(),
        },
        authority: REPOSITORY,
        justification: "Not reachable from the service".to_owned(),
        expires_at: NOW + Duration::days(7),
    }
}

#[tokio::test]
async fn a_principal_with_authority_to_waive_grants_it_and_the_grant_is_audited() {
    let (audit, register) = (Recording::default(), Register::default());
    let granted = grant_waiver(
        &Deciding(Outcome::Permitted),
        &audit,
        &register,
        alice(),
        request(),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(
        *audit.0.lock().unwrap(),
        vec![(alice(), AuditCode::WaiverGranted, Some(granted))]
    );
}

#[tokio::test]
async fn a_principal_without_authority_is_refused_and_the_refusal_is_audited() {
    let (audit, register) = (Recording::default(), Register::default());
    let refused = grant_waiver(
        &Deciding(Outcome::Denied),
        &audit,
        &register,
        alice(),
        request(),
        NOW,
    )
    .await;
    assert!(matches!(refused, Err(WaiverError::Refused)));
    assert_eq!(
        (
            audit.0.lock().unwrap().clone(),
            register.0.lock().unwrap().len()
        ),
        (vec![(alice(), AuditCode::WaiverRefused, None)], 0)
    );
}

#[tokio::test]
async fn an_unjustified_waiver_is_refused_before_anything_is_kept() {
    let (audit, register) = (Recording::default(), Register::default());
    let unjustified = WaiverRequest {
        justification: String::new(),
        ..request()
    };
    let refused = grant_waiver(
        &Deciding(Outcome::Permitted),
        &audit,
        &register,
        alice(),
        unjustified,
        NOW,
    )
    .await;
    assert!(matches!(refused, Err(WaiverError::Invalid(_))));
    assert!(register.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn revoking_a_waiver_is_audited_with_the_waiver_it_revokes() {
    let (audit, register) = (Recording::default(), Register::default());
    let permitted = Deciding(Outcome::Permitted);
    let granted = grant_waiver(&permitted, &audit, &register, alice(), request(), NOW)
        .await
        .unwrap();
    revoke_waiver(
        &permitted,
        &audit,
        &register,
        alice(),
        granted,
        REPOSITORY,
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(
        audit.0.lock().unwrap().last(),
        Some(&(alice(), AuditCode::WaiverRevoked, Some(granted)))
    );
}

#[tokio::test]
async fn a_lapsed_waiver_is_audited_as_the_system_deciding_now() {
    let (audit, register) = (Recording::default(), Register::default());
    let permitted = Deciding(Outcome::Permitted);
    let granted = grant_waiver(&permitted, &audit, &register, alice(), request(), NOW)
        .await
        .unwrap();
    lapse_waivers(&permitted, &audit, &register, NOW + Duration::days(8))
        .await
        .unwrap();
    assert_eq!(
        audit.0.lock().unwrap().last(),
        Some(&(PrincipalId::SYSTEM, AuditCode::WaiverExpired, Some(granted)))
    );
}

#[tokio::test]
async fn a_waiver_within_its_notice_of_expiry_is_listed_as_expiring() {
    let register = Register::default();
    let granted = grant_waiver(
        &Deciding(Outcome::Permitted),
        &Recording::default(),
        &register,
        alice(),
        request(),
        NOW,
    )
    .await
    .unwrap();
    let expiring = expiring_waivers(&register, NOW + Duration::days(1))
        .await
        .unwrap();
    assert_eq!(
        expiring.iter().map(|waiver| waiver.id).collect::<Vec<_>>(),
        vec![granted]
    );
}
