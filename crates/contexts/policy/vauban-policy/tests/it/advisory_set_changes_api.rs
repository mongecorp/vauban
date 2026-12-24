//! `/api/advisory-sets/{version}/changes`: what an advisory set changed, and the released
//! artefacts that became non-compliant under it (UX's Advisory set screen).

use std::sync::Mutex;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_intel::contract::{
    AdvisorySetChanges, AdvisorySetUnavailable, ChangedAdvisory, SetChanges,
};
use vauban_policy::application::port::{
    BecameNonCompliant, DenialAccess, DenialAccessError, Denials, DenialsError, Reevaluations,
    ReevaluationsError,
};
use vauban_policy::domain::{Denial, VerdictKey};
use vauban_policy::infrastructure::http::{AdvisorySetChangesApi, advisory_set_changes_router};

const SESSION: &str = "vauban_session=a-live-session";
const READABLE: Uuid = Uuid::from_u128(1);
const UNREADABLE: Uuid = Uuid::from_u128(2);

fn alice() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(7))
}

fn refusal() -> Denial {
    Denial::mint(
        "no-critical".to_owned(),
        "alice".to_owned(),
        datetime!(2026-12-01 09:00 UTC),
    )
}

/// Advisory set 12 follows 11 and changed 41,350 advisories, GHSA-1 the first listed; no other
/// set was committed.
struct Changes;

impl AdvisorySetChanges for Changes {
    async fn of(&self, version: i64) -> Result<Option<SetChanges>, AdvisorySetUnavailable> {
        Ok((version == 12).then(|| SetChanges {
            previous: 11,
            changed: vec![ChangedAdvisory {
                feed: "npm".to_owned(),
                id: "GHSA-1".to_owned(),
            }],
            changed_count: 41_350,
        }))
    }
}

/// Under set 12, one artefact became non-compliant in each of a readable and an unreadable
/// repository, both refused by the same denial.
struct Became(Denial);

impl Reevaluations for Became {
    async fn were_non_compliant_before(
        &self,
        _: &[VerdictKey],
    ) -> Result<Vec<Option<bool>>, ReevaluationsError> {
        unreachable!("the read lists the set, it does not judge")
    }

    async fn became_non_compliant(
        &self,
        _: &[BecameNonCompliant],
    ) -> Result<(), ReevaluationsError> {
        unreachable!("the read lists the set, it does not keep it")
    }

    async fn became_under(
        &self,
        advisory_set: i64,
    ) -> Result<Vec<BecameNonCompliant>, ReevaluationsError> {
        let became = |repository: &str, authority| BecameNonCompliant {
            advisory_set,
            repository: repository.to_owned(),
            artefact_digest: format!("sha256:{}", "ab".repeat(32)),
            authority,
            denial: self.0.reference.clone(),
        };
        Ok(vec![
            became("releases/app", READABLE),
            became("releases/secret", UNREADABLE),
        ])
    }
}

struct Kept(Denial);

impl Denials for Kept {
    async fn find(&self, reference: &str) -> Result<Option<Denial>, DenialsError> {
        Ok((self.0.reference.as_str() == reference).then(|| self.0.clone()))
    }
}

/// Whoever asks may read the repository under [`READABLE`] and no other; remembers who asked.
#[derive(Default)]
struct Readers {
    asked_by: Mutex<Vec<PrincipalId>>,
}

impl DenialAccess for &'static Readers {
    async fn may_read(
        &self,
        caller: &Caller,
        authority: Option<Uuid>,
    ) -> Result<bool, DenialAccessError> {
        self.asked_by
            .lock()
            .expect("unpoisoned")
            .push(caller.principal());
        Ok(authority == Some(READABLE))
    }

    async fn may_waive(&self, _: &Caller, _: Uuid) -> Result<bool, DenialAccessError> {
        Ok(false)
    }
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION).then(|| Caller::unscoped(alice())))
    }
}

async fn get_with<R: Reevaluations + 'static>(
    reevaluations: R,
    denial: Denial,
    readers: &'static Readers,
    version: &str,
) -> (StatusCode, serde_json::Value) {
    let router = advisory_set_changes_router(AdvisorySetChangesApi::new(
        Changes,
        reevaluations,
        Kept(denial),
        readers,
        Session,
    ));
    let response = router
        .oneshot(
            Request::get(format!("/api/advisory-sets/{version}/changes"))
                .header("cookie", SESSION)
                .body(Body::empty())
                .expect("a request"),
        )
        .await
        .expect("a response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).expect("a JSON body"))
}

async fn get(version: &str) -> (StatusCode, serde_json::Value, &'static Readers) {
    let readers: &'static Readers = Box::leak(Box::default());
    let denial = refusal();
    let (status, body) = get_with(Became(denial.clone()), denial, readers, version).await;
    (status, body, readers)
}

#[tokio::test]
async fn answers_the_set_its_predecessor_and_the_advisories_it_changed() {
    let (status, body, _) = get("12").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (
            &body["advisorySet"],
            &body["previous"],
            &body["changedAdvisories"]
        ),
        (
            &serde_json::json!(12),
            &serde_json::json!(11),
            &serde_json::json!([{ "feed": "npm", "id": "GHSA-1" }])
        )
    );
}

#[tokio::test]
async fn answers_how_many_advisories_the_set_changed_in_all() {
    let (_, body, _) = get("12").await;
    assert_eq!(body["changedAdvisoryCount"], serde_json::json!(41_350));
}

#[tokio::test]
async fn lists_a_released_artefact_that_became_non_compliant_with_its_rule_and_denial() {
    let denial = refusal();
    let readers: &'static Readers = Box::leak(Box::default());
    let (_, body) = get_with(Became(denial.clone()), denial.clone(), readers, "12").await;
    let became = &body["becameNonCompliant"][0];
    assert_eq!(
        (
            &became["repository"],
            &became["artefactDigest"],
            &became["rule"],
            &became["links"]["denial"]["href"]
        ),
        (
            &serde_json::json!("releases/app"),
            &serde_json::json!(format!("sha256:{}", "ab".repeat(32))),
            &serde_json::json!("no-critical"),
            &serde_json::json!(format!("/api/denials/{}", denial.reference.as_str()))
        )
    );
}

#[tokio::test]
async fn names_the_reference_of_the_denial_each_became_non_compliant_under() {
    let denial = refusal();
    let readers: &'static Readers = Box::leak(Box::default());
    let (_, body) = get_with(Became(denial.clone()), denial.clone(), readers, "12").await;
    assert_eq!(
        body["becameNonCompliant"][0]["denialReference"],
        serde_json::json!(denial.reference.as_str())
    );
}

#[tokio::test]
async fn leaves_out_what_the_caller_may_not_read() {
    let (_, body, _) = get("12").await;
    let repositories: Vec<&str> = body["becameNonCompliant"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|became| became["repository"].as_str().expect("a repository"))
        .collect();
    assert_eq!(repositories, vec!["releases/app"]);
}

#[tokio::test]
async fn who_may_read_is_asked_of_the_caller_the_session_names() {
    let (_, _, readers) = get("12").await;
    assert!(
        readers
            .asked_by
            .lock()
            .expect("unpoisoned")
            .iter()
            .all(|asked| *asked == alice())
    );
}

#[tokio::test]
async fn an_advisory_set_never_committed_is_not_found() {
    let (status, body, _) = get("13").await;
    assert_eq!(
        (status, &body["type"]),
        (
            StatusCode::NOT_FOUND,
            &serde_json::json!("urn:vauban:problem:advisory-set-unknown")
        )
    );
}

struct Unreadable;

impl Reevaluations for Unreadable {
    async fn were_non_compliant_before(
        &self,
        _: &[VerdictKey],
    ) -> Result<Vec<Option<bool>>, ReevaluationsError> {
        unreachable!("the read lists the set, it does not judge")
    }

    async fn became_non_compliant(
        &self,
        _: &[BecameNonCompliant],
    ) -> Result<(), ReevaluationsError> {
        unreachable!("the read lists the set, it does not keep it")
    }

    async fn became_under(&self, _: i64) -> Result<Vec<BecameNonCompliant>, ReevaluationsError> {
        Err(ReevaluationsError("down".into()))
    }
}

#[tokio::test]
async fn a_record_that_cannot_be_read_answers_service_unavailable() {
    let readers: &'static Readers = Box::leak(Box::default());
    let (status, _) = get_with(Unreadable, refusal(), readers, "12").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn the_api_document_describes_the_advisory_set_route() {
    let document = vauban_policy::infrastructure::http::openapi();
    assert!(
        document
            .paths
            .paths
            .contains_key("/api/advisory-sets/{version}/changes")
    );
}
