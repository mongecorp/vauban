//! `/api/artefacts/{digest}/composition`: what an artefact the caller may read is made of, and
//! why when nothing can be claimed.

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_composition::contract::{
    ArtefactCompositions, AwaitedCompositions, Component, CompositionQuality, Licence, Limit,
    Occurrence, PartialReason, ReadModelError, Uncomposed, UnknownReason,
};
use vauban_composition::infrastructure::http::{
    ArtefactCompositionApi, artefact_composition_router,
};
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_registry::contract::{ArtefactPlacements, Placement, PlacementsError};
use vauban_storage::contract::Digest;

const SESSION: &str = "vauban_session=a-live-session";
const DIGEST: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";
const UNHELD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const LAYER: &str = "sha256:9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e4f2a9c0e7b1d3a5f6e8c";

fn placement(repository: &str) -> Placement {
    Placement {
        repository: repository.to_owned(),
        authority: Uuid::from_u128(1),
        media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
        tags: Vec::new(),
        is_released: false,
        pushed_at: datetime!(2026-12-01 09:00 UTC),
        aged_from: datetime!(2026-12-01 09:00 UTC),
        package: None,
    }
}

fn rxjs(licence: Licence) -> Occurrence {
    Occurrence {
        component: Component {
            purl: "pkg:npm/rxjs@7.8.1".to_owned(),
            purl_type: "npm".to_owned(),
            namespace: None,
            name: "rxjs".to_owned(),
            version: "7.8.1".to_owned(),
            licence,
            source: None,
        },
        path: "app/node_modules/rxjs/package.json".to_owned(),
        layer: LAYER.to_owned(),
    }
}

/// Where the caller may read the artefact: the registry's check, as a double.
struct Readable(Vec<Placement>);

impl ArtefactPlacements for Readable {
    async fn readable(
        &self,
        _: &Caller,
        digest: &Digest,
    ) -> Result<Vec<Placement>, PlacementsError> {
        Ok(if digest.to_string() == DIGEST {
            self.0.clone()
        } else {
            Vec::new()
        })
    }
}

/// The composition recorded for every artefact, as the test says.
struct Recorded(Option<CompositionQuality>, Vec<Occurrence>);

impl ArtefactCompositions for Recorded {
    async fn quality(&self, _: &str) -> Result<Option<CompositionQuality>, ReadModelError> {
        Ok(self.0.clone())
    }

    async fn occurrences(&self, _: &str) -> Result<Vec<Occurrence>, ReadModelError> {
        Ok(self.1.clone())
    }

    async fn facts_version(&self, _: &str) -> Result<i64, ReadModelError> {
        Ok(1)
    }
    async fn quality_among(
        &self,
        _: &[String],
    ) -> Result<std::collections::HashMap<String, CompositionQuality>, ReadModelError> {
        unreachable!("a page of artefacts is not composed here")
    }
    async fn occurrences_among(
        &self,
        _: &[String],
    ) -> Result<std::collections::HashMap<String, Vec<Occurrence>>, ReadModelError> {
        unreachable!("a page of artefacts is not composed here")
    }
}

/// Why an artefact with nothing recorded has no composition, as the test says.
struct Because(Uncomposed);

impl AwaitedCompositions for Because {
    async fn why_uncomposed(&self, _: &Digest) -> Result<Uncomposed, ReadModelError> {
        Ok(self.0)
    }
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

async fn get(readable: Vec<Placement>, recorded: Recorded, digest: &str) -> (StatusCode, Value) {
    get_uncomposed(readable, recorded, Uncomposed::Awaited, digest).await
}

async fn get_uncomposed(
    readable: Vec<Placement>,
    recorded: Recorded,
    why: Uncomposed,
    digest: &str,
) -> (StatusCode, Value) {
    let router = artefact_composition_router(ArtefactCompositionApi::new(
        Readable(readable),
        recorded,
        Because(why),
        Session,
    ));
    let request = Request::get(format!("/api/artefacts/{digest}/composition"))
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");
    let response = router.oneshot(request).await.expect("a response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn answers_each_component_of_an_artefact_at_the_path_and_layer_it_was_found() {
    let recorded = Recorded(
        Some(CompositionQuality::Complete),
        vec![rxjs(Licence::Expression("Apache-2.0".to_owned()))],
    );

    let answer = get(vec![placement("released/app")], recorded, DIGEST).await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "quality": "complete",
                "components": [{
                    "purl": "pkg:npm/rxjs@7.8.1",
                    "name": "rxjs",
                    "version": "7.8.1",
                    "licence": "Apache-2.0",
                    "path": "app/node_modules/rxjs/package.json",
                    "layer": LAYER,
                }],
            })
        )
    );
}

#[tokio::test]
async fn answers_a_licence_nobody_could_determine_by_leaving_it_out() {
    let recorded = Recorded(
        Some(CompositionQuality::Complete),
        vec![rxjs(Licence::Undetermined)],
    );

    let (_, composition) = get(vec![placement("released/app")], recorded, DIGEST).await;

    assert_eq!(composition["components"][0].get("licence"), None);
}

#[tokio::test]
async fn answers_an_unknown_composition_with_why_nothing_can_be_claimed() {
    let recorded = Recorded(
        Some(CompositionQuality::Unknown {
            reason: UnknownReason::LimitCrossed {
                layer: LAYER.to_owned(),
                limit: Limit::Entries,
            },
        }),
        Vec::new(),
    );

    let answer = get(vec![placement("released/app")], recorded, DIGEST).await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "quality": "unknown",
                "unknown": {
                    "reason": "limit-crossed",
                    "explanation": format!("Reading layer {LAYER} crossed the entry count limit."),
                },
                "components": [],
            })
        )
    );
}

#[tokio::test]
async fn answers_a_partial_composition_with_each_record_that_could_not_be_read() {
    let recorded = Recorded(
        Some(CompositionQuality::Partial {
            reasons: vec![PartialReason {
                path: "var/lib/dpkg/status".to_owned(),
                detail: "a stanza without a version".to_owned(),
            }],
        }),
        Vec::new(),
    );

    let (_, composition) = get(vec![placement("released/app")], recorded, DIGEST).await;

    assert_eq!(
        (&composition["quality"], &composition["partial"]),
        (
            &json!("partial"),
            &json!([{ "path": "var/lib/dpkg/status", "detail": "a stanza without a version" }])
        )
    );
}

#[tokio::test]
async fn answers_a_composition_not_yet_recorded_as_pending() {
    let answer = get(
        vec![placement("released/app")],
        Recorded(None, Vec::new()),
        DIGEST,
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({ "quality": "pending", "components": [] })
        )
    );
}

/// How an artefact with nothing recorded is answered, for the reason it has no composition.
async fn unrecorded(why: Uncomposed) -> Value {
    let held = vec![placement("released/app")];
    let (_, composition) = get_uncomposed(held, Recorded(None, Vec::new()), why, DIGEST).await;
    composition["quality"].clone()
}

#[tokio::test]
async fn answers_what_vauban_reads_nothing_inside_as_not_read() {
    assert_eq!(unrecorded(Uncomposed::Never).await, "not-read");
}

#[tokio::test]
async fn answers_a_composition_whose_reading_was_given_up_as_given_up() {
    assert_eq!(unrecorded(Uncomposed::GivenUp).await, "given-up");
}

#[tokio::test]
async fn answers_an_image_index_as_read_image_by_image() {
    assert_eq!(unrecorded(Uncomposed::Listing).await, "per-image");
}

#[tokio::test]
async fn answers_an_artefact_the_caller_may_read_nowhere_as_it_answers_an_unknown_one() {
    let unreadable = get(
        Vec::new(),
        Recorded(Some(CompositionQuality::Complete), Vec::new()),
        DIGEST,
    )
    .await;
    let unknown = get(
        vec![placement("released/app")],
        Recorded(Some(CompositionQuality::Complete), Vec::new()),
        UNHELD,
    )
    .await;

    assert_eq!(unreadable, unknown);
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
}
