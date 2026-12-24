//! `/api/advisories/{id}/affected`: what an advisory affects across the install, in three groups,
//! the affected listed a page at a time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_intel::application::port::{AdvisoryReference, ResolvedAdvisory};
use vauban_intel::application::{
    AffectedAnswer, AffectedArtefact, AffectedByError, AffectedGroup, CauseCount, FindAffected,
    PageCursor, Pages, UndeterminedArtefact, UndeterminedCause, UndeterminedGroup,
};
use vauban_intel::infrastructure::http::{AffectedApi, affected_router};
use vauban_registry::contract::{HeldPackage, NPM_TARBALL, Placement};

const SESSION: &str = "vauban_session=a-live-session";
const ADDRESS: &str = "/api/advisories/CVE-2026-1234/affected";
const RELEASED: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
const HELD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000002";

/// A live session names someone when the request carries [`SESSION`].
struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

fn ghsa() -> AdvisoryReference {
    AdvisoryReference {
        feed: "GHSA".to_owned(),
        id: "GHSA-7fh5-64p2-3v2j".to_owned(),
    }
}

const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";

fn tagged(repository: &str, media_type: &str, tag: &str) -> Placement {
    Placement {
        repository: repository.to_owned(),
        authority: Uuid::from_u128(1),
        media_type: media_type.to_owned(),
        tags: vec![tag.to_owned()],
        is_released: false,
        pushed_at: time::OffsetDateTime::UNIX_EPOCH,
        aged_from: time::OffsetDateTime::UNIX_EPOCH,
        package: None,
    }
}

fn affected(digest: &str, is_released: bool) -> AffectedArtefact {
    AffectedArtefact {
        digest: digest.to_owned(),
        is_released,
        advisories: vec![ghsa()],
    }
}

/// One released artefact affected, two undetermined (one not yet analysed), one unaffected;
/// more of the affected and of the undetermined follow.
fn one_of_each() -> Option<AffectedAnswer> {
    Some(AffectedAnswer {
        advisories: vec![ResolvedAdvisory {
            advisory: ghsa(),
            is_withdrawn: false,
            is_no_longer_listed: false,
        }],
        more_advisories: 3,
        affected: AffectedGroup {
            count: 2,
            artefacts: vec![affected(RELEASED, true)],
            next: Some(PageCursor {
                is_released: true,
                digest: RELEASED.to_owned(),
            }),
        },
        undetermined: UndeterminedGroup {
            count: 2,
            causes: vec![
                CauseCount {
                    cause: UndeterminedCause::NotAnalysed,
                    count: 1,
                },
                CauseCount {
                    cause: UndeterminedCause::PartialComposition,
                    count: 1,
                },
            ],
            artefacts: vec![UndeterminedArtefact {
                digest: HELD.to_owned(),
                is_released: false,
                cause: UndeterminedCause::PartialComposition,
            }],
            next: Some(PageCursor {
                is_released: false,
                digest: HELD.to_owned(),
            }),
        },
        unaffected: 1,
        judged_on_supplied: 0,
        placements: HashMap::from([
            (
                RELEASED.to_owned(),
                vec![tagged("released/app", IMAGE, "1.0")],
            ),
            (
                HELD.to_owned(),
                vec![Placement {
                    package: Some(HeldPackage {
                        name: "left-pad".to_owned(),
                        version: "1.0.0".to_owned(),
                    }),
                    ..tagged("npm/team", NPM_TARBALL, "latest")
                }],
            ),
        ]),
    })
}

/// Answers what it is given; remembers the pages it was asked for.
#[derive(Clone)]
struct Answering {
    answer: Option<AffectedAnswer>,
    asked_for: Arc<Mutex<Pages>>,
}

impl Answering {
    fn with(answer: Option<AffectedAnswer>) -> Self {
        Self {
            answer,
            asked_for: Arc::default(),
        }
    }
}

impl FindAffected for Answering {
    async fn answer(
        &self,
        _: &Caller,
        _: &str,
        pages: Pages,
    ) -> Result<Option<AffectedAnswer>, AffectedByError> {
        *self.asked_for.lock().unwrap() = pages;
        Ok(self.answer.clone())
    }
}

async fn get_at(answering: Answering, uri: &str, cookie: Option<&str>) -> (StatusCode, Value) {
    let app = affected_router(AffectedApi::new(answering, Session));
    let mut request = Request::get(uri);
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    let response = app
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get(answering: Answering) -> (StatusCode, Value) {
    get_at(answering, ADDRESS, Some(SESSION)).await
}

#[tokio::test]
async fn answers_how_many_artefacts_are_affected_undetermined_and_unaffected() {
    let (status, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (
            &body["affected"]["count"],
            &body["undetermined"]["count"],
            &body["unaffected"]["count"]
        ),
        (&json!(2), &json!(2), &json!(1))
    );
}

#[tokio::test]
async fn names_each_record_the_id_resolves_to_and_whether_it_was_withdrawn() {
    let (_, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(
        body["advisories"],
        json!([{
            "feed": "GHSA",
            "id": "GHSA-7fh5-64p2-3v2j",
            "isWithdrawn": false,
            "isNoLongerListed": false
        }])
    );
}

#[tokio::test]
async fn counts_the_records_the_id_names_beyond_those_listed() {
    let (_, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(body["moreAdvisories"], json!(3));
}

#[tokio::test]
async fn says_which_record_its_feed_no_longer_lists() {
    let mut answer = one_of_each().expect("an answer");
    answer.advisories[0].is_no_longer_listed = true;

    let (_, body) = get(Answering::with(Some(answer))).await;

    assert_eq!(body["advisories"][0]["isNoLongerListed"], json!(true));
}

#[tokio::test]
async fn lists_each_affected_artefact_with_where_it_is_held_and_the_records_found_in_it() {
    let (_, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(
        body["affected"]["artefacts"],
        json!([{
            "digest": RELEASED,
            "placements": [
                { "repository": "released/app", "mediaType": IMAGE, "tags": ["1.0"] },
            ],
            "isReleased": true,
            "advisories": [{ "feed": "GHSA", "id": "GHSA-7fh5-64p2-3v2j" }],
        }])
    );
}

#[tokio::test]
async fn leads_to_the_next_page_of_affected_artefacts() {
    let (_, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(
        body["affected"]["links"]["next"],
        json!({ "method": "GET", "href": format!("{ADDRESS}?affectedAfter=released:{RELEASED}") })
    );
}

#[tokio::test]
async fn reads_the_page_after_the_artefact_the_link_names() {
    let answering = Answering::with(one_of_each());

    get_at(
        answering.clone(),
        &format!("{ADDRESS}?affectedAfter=held:{HELD}"),
        Some(SESSION),
    )
    .await;

    assert_eq!(
        *answering.asked_for.lock().unwrap(),
        Pages {
            affected_after: Some(PageCursor {
                is_released: false,
                digest: HELD.to_owned(),
            }),
            undetermined_after: None,
        }
    );
}

#[tokio::test]
async fn lists_each_undetermined_artefact_with_where_it_is_held_and_why() {
    let (_, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(
        body["undetermined"]["artefacts"],
        json!([{
            "digest": HELD,
            "placements": [{
                "repository": "npm/team",
                "mediaType": NPM_TARBALL,
                "package": { "name": "left-pad", "version": "1.0.0" },
                "tags": ["latest"],
            }],
            "isReleased": false,
            "cause": "partial-composition",
        }])
    );
}

#[tokio::test]
async fn breaks_the_undetermined_down_by_cause_the_not_yet_analysed_included() {
    let (_, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(
        body["undetermined"]["causes"],
        json!([
            { "cause": "not-analysed", "count": 1 },
            { "cause": "partial-composition", "count": 1 },
        ])
    );
}

#[tokio::test]
async fn leads_to_the_next_page_of_undetermined_artefacts() {
    let (_, body) = get(Answering::with(one_of_each())).await;

    assert_eq!(
        body["undetermined"]["links"]["next"],
        json!({ "method": "GET", "href": format!("{ADDRESS}?undeterminedAfter=held:{HELD}") })
    );
}

#[tokio::test]
async fn reads_the_page_of_undetermined_artefacts_after_the_one_the_link_names() {
    let answering = Answering::with(one_of_each());

    get_at(
        answering.clone(),
        &format!("{ADDRESS}?undeterminedAfter=released:{RELEASED}"),
        Some(SESSION),
    )
    .await;

    assert_eq!(
        answering.asked_for.lock().unwrap().undetermined_after,
        Some(PageCursor {
            is_released: true,
            digest: RELEASED.to_owned(),
        })
    );
}

#[tokio::test]
async fn refuses_a_page_after_a_cursor_it_never_offered() {
    let (status, body) = get_at(
        Answering::with(one_of_each()),
        &format!("{ADDRESS}?affectedAfter=somewhere"),
        Some(SESSION),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["type"], "urn:vauban:problem:cursor-malformed");
}

#[tokio::test]
async fn says_how_many_undetermined_artefacts_were_judged_on_a_supplied_sbom() {
    let answer = one_of_each().map(|answer| AffectedAnswer {
        judged_on_supplied: 1,
        ..answer
    });

    let (_, body) = get(Answering::with(answer)).await;

    assert_eq!(body["judgedOnSupplied"], json!(1));
}

#[tokio::test]
async fn answers_an_id_no_feed_knows_with_no_record_and_nothing_counted() {
    let (status, body) = get(Answering::with(None)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "advisories": [],
            "moreAdvisories": 0,
            "affected": { "count": 0, "artefacts": [], "links": {} },
            "undetermined": { "count": 0, "causes": [], "artefacts": [], "links": {} },
            "unaffected": { "count": 0 },
        })
    );
}

#[tokio::test]
async fn refuses_a_request_without_a_session() {
    let (status, _) = get_at(Answering::with(one_of_each()), ADDRESS, None).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
