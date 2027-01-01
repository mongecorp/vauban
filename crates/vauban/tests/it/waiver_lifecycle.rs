use std::sync::Mutex;

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditError, AuditEvent, Decision, Outcome, PrincipalId, Resource,
};
use vauban_intel::contract::{AdvisoryRecords, FindingsUnavailable, NamedRecord};
use vauban_policy::application::port::{
    LapseWaivers, WaiverCounts, WaiverListing, WaiverPlace, WaiverRegister, Waivers, WaiversError,
};
use vauban_policy::application::{
    WaiverError, WaiverLapsing, expiring_waivers, grant_waiver, lapse_waivers, revoke_waiver,
};
use vauban_policy::domain::{InvalidWaiver, RegisteredWaiver, Waiver, WaiverRequest, WaiverScope};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn grants() -> PostgresGrants {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PostgresGrants::new(
        PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts"),
    )
}

/// A repository of its own, so no other test's grant reaches it.
fn repository() -> Uuid {
    Uuid::now_v7()
}

/// A principal of its own, granted waive on `repository`.
async fn waiver_author(grants: &PostgresGrants, repository: Uuid) -> PrincipalId {
    let actor = PrincipalId::from_uuid(Uuid::now_v7());
    let grant = Grant::new(actor, Action::Waive, Resource::repository(repository))
        .expect("waive can be granted");
    grants.give(&grant).await.expect("the grant is kept");
    actor
}

/// The actor, code, waiver and outcome of an audit record.
type Record = (PrincipalId, AuditCode, Option<Uuid>, Outcome);

#[derive(Default)]
struct Recording(Mutex<Vec<Record>>);

impl Audit for Recording {
    async fn record(&self, decision: &Decision, event: AuditEvent) -> Result<(), AuditError> {
        self.0.lock().expect("the recording is not poisoned").push((
            decision.actor(),
            event.code,
            event.waiver,
            decision.outcome(),
        ));
        Ok(())
    }
}

impl Recording {
    fn records(&self) -> Vec<Record> {
        self.0
            .lock()
            .expect("the recording is not poisoned")
            .clone()
    }
}

#[derive(Default)]
struct Register(Mutex<Vec<Waiver>>);

impl Register {
    fn kept(&self) -> Vec<Waiver> {
        self.0.lock().expect("the register is not poisoned").clone()
    }
}

impl Waivers for Register {
    async fn current_version(&self) -> Result<i64, WaiversError> {
        Ok(0)
    }
    async fn keep(&self, waiver: &Waiver, _: PrincipalId) -> Result<i64, WaiversError> {
        self.0
            .lock()
            .expect("the register is not poisoned")
            .push(waiver.clone());
        Ok(1)
    }
    async fn revoke(
        &self,
        id: Uuid,
        _: PrincipalId,
        _: OffsetDateTime,
    ) -> Result<i64, WaiversError> {
        let mut kept = self.0.lock().expect("the register is not poisoned");
        let before = kept.len();
        kept.retain(|waiver| waiver.id != id);
        if kept.len() == before {
            return Err(WaiversError::NotLive);
        }
        Ok(2)
    }
    async fn current(&self, _: OffsetDateTime) -> Result<(i64, Vec<Waiver>), WaiversError> {
        unreachable!("only judging reads the waivers with their version")
    }
    async fn live(&self, _: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        Ok(self.kept())
    }
    async fn lapse(&self, now: OffsetDateTime) -> Result<Vec<Waiver>, WaiversError> {
        let mut kept = self.0.lock().expect("the register is not poisoned");
        let (lapsed, live) = kept.drain(..).partition(|waiver| waiver.expires_at <= now);
        *kept = live;
        Ok(lapsed)
    }
    async fn expiring_within(
        &self,
        now: OffsetDateTime,
        within: Duration,
    ) -> Result<Vec<Waiver>, WaiversError> {
        Ok(self
            .kept()
            .into_iter()
            .filter(|waiver| waiver.expires_at <= now + within)
            .collect())
    }
}

impl WaiverRegister for Register {
    async fn authorities(&self) -> Result<Vec<Uuid>, WaiversError> {
        unreachable!("no one lists the register here")
    }
    async fn page(
        &self,
        _: &[Uuid],
        _: WaiverListing,
        _: OffsetDateTime,
        _: Option<WaiverPlace>,
        _: i64,
    ) -> Result<Vec<RegisteredWaiver>, WaiversError> {
        unreachable!("no one lists the register here")
    }
    async fn counts(&self, _: &[Uuid], _: OffsetDateTime) -> Result<WaiverCounts, WaiversError> {
        unreachable!("no one lists the register here")
    }
    async fn registered(&self, id: Uuid) -> Result<Option<RegisteredWaiver>, WaiversError> {
        Ok(self
            .kept()
            .into_iter()
            .find(|waiver| waiver.id == id)
            .map(in_force))
    }
}

/// The register keeps only waivers in force; one lapsed or revoked is gone from it.
fn in_force(waiver: Waiver) -> RegisteredWaiver {
    RegisteredWaiver {
        waiver,
        ended: None,
    }
}

/// What feeds know: `CVE-2026-1234` is aliased by one record in each of two feeds; nothing else is
/// known.
struct Feeds;

impl AdvisoryRecords for Feeds {
    async fn named(&self, id: &str) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        let aliasing = |record: &str| NamedRecord {
            id: record.to_owned(),
            aliases: vec!["CVE-2026-1234".to_owned()],
            upstream: Vec::new(),
        };
        Ok(match id {
            "CVE-2026-1234" => vec![aliasing("GHSA-aaaa-bbbb-cccc"), aliasing("DSA-5000-1")],
            _ => Vec::new(),
        })
    }

    async fn recorded(&self, _: &[String]) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        unreachable!("no artefact is judged here")
    }
}

fn request(repository: Uuid, now: OffsetDateTime) -> WaiverRequest {
    WaiverRequest {
        advisory: "CVE-2026-1234".to_owned(),
        scope: WaiverScope::Repository {
            repository: "team/app".to_owned(),
        },
        authority: repository,
        justification: "Not reachable from the service".to_owned(),
        expires_at: now + Duration::days(7),
    }
}

#[tokio::test]
async fn a_principal_with_authority_to_waive_grants_it_and_the_grant_is_audited() {
    let (grants, audit, register) = (grants().await, Recording::default(), Register::default());
    let (repository, now) = (repository(), OffsetDateTime::now_utc());
    let author = waiver_author(&grants, repository).await;
    let granted = grant_waiver(
        &LocalAuthorisation::new(grants),
        &audit,
        &register,
        &Feeds,
        author,
        request(repository, now),
        now,
    )
    .await
    .expect("an authorised, justified waiver is granted");
    assert_eq!(
        audit.records(),
        vec![(
            author,
            AuditCode::WaiverGranted,
            Some(granted),
            Outcome::Permitted
        )]
    );
}

#[tokio::test]
async fn a_principal_without_authority_is_refused_and_the_refusal_is_audited() {
    let (audit, register) = (Recording::default(), Register::default());
    let (repository, now) = (repository(), OffsetDateTime::now_utc());
    let stranger = PrincipalId::from_uuid(Uuid::now_v7());
    let refused = grant_waiver(
        &LocalAuthorisation::new(grants().await),
        &audit,
        &register,
        &Feeds,
        stranger,
        request(repository, now),
        now,
    )
    .await;
    assert!(matches!(refused, Err(WaiverError::Refused)));
    assert_eq!(
        (audit.records(), register.kept()),
        (
            vec![(stranger, AuditCode::WaiverRefused, None, Outcome::Denied)],
            vec![]
        )
    );
}

#[tokio::test]
async fn an_unjustified_waiver_is_refused_before_anything_is_kept() {
    let (grants, register) = (grants().await, Register::default());
    let (repository, now) = (repository(), OffsetDateTime::now_utc());
    let author = waiver_author(&grants, repository).await;
    let unjustified = WaiverRequest {
        justification: String::new(),
        ..request(repository, now)
    };
    let refused = grant_waiver(
        &LocalAuthorisation::new(grants),
        &Recording::default(),
        &register,
        &Feeds,
        author,
        unjustified,
        now,
    )
    .await;
    assert!(matches!(refused, Err(WaiverError::Invalid(_))));
    assert!(register.kept().is_empty());
}

#[tokio::test]
async fn revoking_a_waiver_is_audited_with_the_waiver_it_revokes() {
    let (grants, audit, register) = (grants().await, Recording::default(), Register::default());
    let (repository, now) = (repository(), OffsetDateTime::now_utc());
    let author = waiver_author(&grants, repository).await;
    let authorisation = LocalAuthorisation::new(grants);
    let granted = grant_waiver(
        &authorisation,
        &audit,
        &register,
        &Feeds,
        author,
        request(repository, now),
        now,
    )
    .await
    .expect("an authorised, justified waiver is granted");
    revoke_waiver(
        &authorisation,
        &audit,
        &register,
        author,
        granted,
        repository,
        now,
    )
    .await
    .expect("the author revokes the waiver");
    assert_eq!(
        audit.records().last(),
        Some(&(
            author,
            AuditCode::WaiverRevoked,
            Some(granted),
            Outcome::Permitted
        ))
    );
}

#[tokio::test]
async fn a_lapsed_waiver_is_audited_as_the_system_permitted_to_lapse_it() {
    let (grants, audit, register) = (grants().await, Recording::default(), Register::default());
    let (repository, now) = (repository(), OffsetDateTime::now_utc());
    let author = waiver_author(&grants, repository).await;
    let authorisation = LocalAuthorisation::new(grants);
    let granted = grant_waiver(
        &authorisation,
        &audit,
        &register,
        &Feeds,
        author,
        request(repository, now),
        now,
    )
    .await
    .expect("an authorised, justified waiver is granted");
    lapse_waivers(&authorisation, &audit, &register, now + Duration::days(8))
        .await
        .expect("expired waivers lapse");
    assert_eq!(
        audit.records().last(),
        Some(&(
            PrincipalId::SYSTEM,
            AuditCode::WaiverExpired,
            Some(granted),
            Outcome::Permitted
        ))
    );
}

#[tokio::test]
async fn a_waiver_within_its_notice_of_expiry_is_listed_as_expiring() {
    let (grants, register) = (grants().await, Register::default());
    let (repository, now) = (repository(), OffsetDateTime::now_utc());
    let author = waiver_author(&grants, repository).await;
    let granted = grant_waiver(
        &LocalAuthorisation::new(grants),
        &Recording::default(),
        &register,
        &Feeds,
        author,
        request(repository, now),
        now,
    )
    .await
    .expect("an authorised, justified waiver is granted");
    let expiring = expiring_waivers(&register, now + Duration::days(1))
        .await
        .expect("the register lists expiring waivers");
    assert_eq!(
        expiring.iter().map(|waiver| waiver.id).collect::<Vec<_>>(),
        vec![granted]
    );
}

#[tokio::test]
async fn a_waiver_whose_expiry_has_passed_is_out_of_force_once_lapsed() {
    let (grants, register) = (grants().await, Register::default());
    let (repository, now) = (repository(), OffsetDateTime::now_utc());
    let author = waiver_author(&grants, repository).await;
    let authorisation = LocalAuthorisation::new(grants);
    let audit = Recording::default();
    let granted = grant_waiver(
        &authorisation,
        &audit,
        &register,
        &Feeds,
        author,
        request(repository, now),
        now,
    )
    .await
    .expect("an authorised, justified waiver is granted");
    let lapsing = WaiverLapsing {
        authorisation,
        audit,
        waivers: register,
    };
    let is_out_of_force = lapsing
        .lapse(granted, now + Duration::days(8))
        .await
        .expect("expired waivers lapse");
    assert!(is_out_of_force);
}

#[tokio::test]
async fn a_waiver_whose_expiry_is_still_ahead_by_this_clock_stays_in_force() {
    let (grants, register) = (grants().await, Register::default());
    let (repository, now) = (repository(), OffsetDateTime::now_utc());
    let author = waiver_author(&grants, repository).await;
    let authorisation = LocalAuthorisation::new(grants);
    let audit = Recording::default();
    let granted = grant_waiver(
        &authorisation,
        &audit,
        &register,
        &Feeds,
        author,
        request(repository, now),
        now,
    )
    .await
    .expect("an authorised, justified waiver is granted");
    let lapsing = WaiverLapsing {
        authorisation,
        audit,
        waivers: register,
    };
    let is_out_of_force = lapsing
        .lapse(granted, now)
        .await
        .expect("expired waivers lapse");
    assert!(!is_out_of_force);
}

#[tokio::test]
async fn a_waiver_asked_for_by_an_alias_is_kept_for_the_records_it_names() {
    let (grants, register) = (grants().await, Register::default());
    let (repository, now) = (repository(), OffsetDateTime::now_utc());
    let author = waiver_author(&grants, repository).await;

    grant_waiver(
        &LocalAuthorisation::new(grants),
        &Recording::default(),
        &register,
        &Feeds,
        author,
        request(repository, now),
        now,
    )
    .await
    .expect("a waiver of a known advisory is granted");

    let kept: Vec<Vec<String>> = register
        .kept()
        .into_iter()
        .map(|waiver| waiver.records)
        .collect();
    assert_eq!(
        kept,
        [vec![
            "GHSA-aaaa-bbbb-cccc".to_owned(),
            "DSA-5000-1".to_owned()
        ]]
    );
}

#[tokio::test]
async fn a_waiver_of_an_advisory_no_feed_knows_is_refused() {
    let (grants, register) = (grants().await, Register::default());
    let (repository, now) = (repository(), OffsetDateTime::now_utc());
    let author = waiver_author(&grants, repository).await;
    let unknown = WaiverRequest {
        advisory: "CVE-2026-12345".to_owned(),
        ..request(repository, now)
    };

    let refused = grant_waiver(
        &LocalAuthorisation::new(grants),
        &Recording::default(),
        &register,
        &Feeds,
        author,
        unknown,
        now,
    )
    .await;

    assert!(matches!(
        refused,
        Err(WaiverError::Invalid(InvalidWaiver::UnknownAdvisory))
    ));
    assert_eq!(register.kept(), []);
}
