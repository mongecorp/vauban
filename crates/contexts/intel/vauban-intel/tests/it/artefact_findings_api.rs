//! `/api/artefacts/{digest}/findings`: the advisories that affect what an artefact the caller may
//! read is made of.

use std::collections::{HashMap, HashSet};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_intel::application::port::{AdvisoryReference, CveOfAdvisories, FeedsNoLongerSynced};
use vauban_intel::contract::{
    ArtefactFindings, BaseScore, ComparedComponents, Comparison, FindingsUnavailable,
    PublishedFinding, Scoring,
};
use vauban_intel::infrastructure::http::{ArtefactFindingsApi, artefact_findings_router};
use vauban_registry::contract::{
    ArtefactPlacements, ImagesOfIndexes, ListedImage, ListedPlatform, Placement, PlacementsError,
};
use vauban_storage::contract::Digest;

const SESSION: &str = "vauban_session=a-live-session";
const DIGEST: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";
const UNHELD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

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

fn finding(severity: Option<&str>, fixed_version: Option<&str>) -> PublishedFinding {
    PublishedFinding {
        advisory: "GHSA-7fh5-64p2-3v2j".to_owned(),
        feed: "GHSA".to_owned(),
        component: "pkg:npm/rxjs@7.8.1".to_owned(),
        path: "app/node_modules/rxjs/package.json".to_owned(),
        severity: severity.map(str::to_owned),
        scoring: Scoring::NotScoredYet,
        fixed_version: fixed_version.map(str::to_owned),
        is_version_compared: true,
        is_informational: false,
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

/// The images every index lists, as the test says.
struct Lists(Vec<ListedImage>);

impl ImagesOfIndexes for Lists {
    async fn images_of(
        &self,
        _: &Caller,
        _: &Digest,
    ) -> Result<Option<Vec<ListedImage>>, PlacementsError> {
        Ok(Some(self.0.clone()))
    }
}

/// The findings kept for every artefact, as the test says.
struct Kept(Vec<PublishedFinding>);

impl ArtefactFindings for Kept {
    async fn of(&self, _: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        Ok(self.0.clone())
    }
    async fn of_among(
        &self,
        _: &[String],
    ) -> Result<std::collections::HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable> {
        unreachable!("no index is read here")
    }

    async fn matching_of(
        &self,
        _: &str,
    ) -> Result<vauban_intel::contract::Matching, FindingsUnavailable> {
        Ok(vauban_intel::contract::Matching::Settled)
    }

    async fn matching_among(
        &self,
        _: &[String],
    ) -> Result<
        std::collections::HashMap<String, vauban_intel::contract::Matching>,
        FindingsUnavailable,
    > {
        unreachable!("a page of artefacts is not matched here")
    }
}

/// How many components were not compared with any advisory, as the test says.
struct Compared(Option<Comparison>);

impl ComparedComponents for Compared {
    async fn comparison(&self, _: &str) -> Result<Option<Comparison>, FindingsUnavailable> {
        Ok(self.0.clone())
    }
}

/// The one CVE each advisory comes from, by its id, as the test says.
struct About(Vec<(&'static str, &'static str)>);

impl CveOfAdvisories for About {
    async fn cve_of(
        &self,
        advisories: &[AdvisoryReference],
    ) -> Result<HashMap<AdvisoryReference, String>, FindingsUnavailable> {
        let named = advisories.iter().filter_map(|advisory| {
            let (_, cve) = self.0.iter().find(|(id, _)| *id == advisory.id)?;
            Some((advisory.clone(), (*cve).to_owned()))
        });
        Ok(named.collect())
    }
}

/// Every feed is synced but Alpine's.
impl FeedsNoLongerSynced for About {
    async fn no_longer_synced(&self) -> Result<HashSet<String>, FindingsUnavailable> {
        Ok(HashSet::from(["Alpine".to_owned()]))
    }
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

async fn get(
    readable: Vec<Placement>,
    kept: Vec<PublishedFinding>,
    digest: &str,
) -> (StatusCode, Value) {
    get_compared(readable, kept, None, digest).await
}

async fn get_compared(
    readable: Vec<Placement>,
    kept: Vec<PublishedFinding>,
    comparison: Option<Comparison>,
    digest: &str,
) -> (StatusCode, Value) {
    get_about(readable, kept, comparison, Vec::new(), digest).await
}

async fn get_about(
    readable: Vec<Placement>,
    kept: Vec<PublishedFinding>,
    comparison: Option<Comparison>,
    about: Vec<(&'static str, &'static str)>,
    digest: &str,
) -> (StatusCode, Value) {
    let router = artefact_findings_router(ArtefactFindingsApi::new(
        Readable(readable),
        Lists(Vec::new()),
        Kept(kept),
        Compared(comparison),
        About(about),
        Session,
    ));
    answered(router, digest).await
}

async fn answered(router: Router, digest: &str) -> (StatusCode, Value) {
    let request = Request::get(format!("/api/artefacts/{digest}/findings"))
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
async fn answers_each_advisory_affecting_a_component_at_its_path_with_what_fixes_it() {
    let answer = get(
        vec![placement("released/app")],
        vec![finding(Some("HIGH"), Some("7.8.2"))],
        DIGEST,
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "findings": [{
                    "advisory": "GHSA-7fh5-64p2-3v2j",
                    "feed": "GHSA",
                    "isFeedSynced": true,
                    "component": "pkg:npm/rxjs@7.8.1",
                    "path": "app/node_modules/rxjs/package.json",
                    "severity": "HIGH",
                    "fixedVersion": "7.8.2",
                    "isVersionCompared": true,
                }],
            })
        )
    );
}

#[tokio::test]
async fn says_the_cve_a_finding_is_about_where_its_advisory_comes_from_one_alone() {
    let alone = PublishedFinding {
        advisory: "ALPINE-CVE-2023-42363".to_owned(),
        ..finding(None, None)
    };
    let gathering = PublishedFinding {
        advisory: "DSA-5000-1".to_owned(),
        ..finding(None, None)
    };

    let (_, answer) = get_about(
        vec![placement("released/app")],
        vec![alone, gathering],
        None,
        vec![("ALPINE-CVE-2023-42363", "CVE-2023-42363")],
        DIGEST,
    )
    .await;

    assert_eq!(
        [
            answer["findings"][0].get("cve"),
            answer["findings"][1].get("cve")
        ],
        [Some(&json!("CVE-2023-42363")), None]
    );
}

#[tokio::test]
async fn leaves_out_a_severity_the_feed_does_not_state_and_a_fix_nobody_published() {
    let (_, findings) = get(
        vec![placement("released/app")],
        vec![finding(None, None)],
        DIGEST,
    )
    .await;

    assert_eq!(
        (
            findings["findings"][0].get("severity"),
            findings["findings"][0].get("fixedVersion")
        ),
        (None, None)
    );
}

#[tokio::test]
async fn gives_the_score_its_advisory_states_beside_the_severity() {
    let scored = PublishedFinding {
        scoring: Scoring::Stated(BaseScore::new(9.8).expect("a base score")),
        ..finding(Some("CRITICAL"), None)
    };

    let (_, findings) = get(vec![placement("released/app")], vec![scored], DIGEST).await;

    assert_eq!(
        (
            findings["findings"][0]["score"].clone(),
            findings["findings"][0]["isScoreStated"].clone()
        ),
        (json!(9.8), json!(true))
    );
}

#[tokio::test]
async fn says_its_advisory_states_no_score() {
    let unscored = PublishedFinding {
        scoring: Scoring::NoneStated,
        ..finding(Some("HIGH"), None)
    };

    let (_, findings) = get(vec![placement("released/app")], vec![unscored], DIGEST).await;

    assert_eq!(
        (
            findings["findings"][0].get("score"),
            findings["findings"][0].get("isScoreStated")
        ),
        (None, Some(&json!(false)))
    );
}

#[tokio::test]
async fn claims_nothing_of_a_score_not_read_yet() {
    let (_, findings) = get(
        vec![placement("released/app")],
        vec![finding(Some("HIGH"), None)],
        DIGEST,
    )
    .await;

    assert_eq!(
        (
            findings["findings"][0].get("score"),
            findings["findings"][0].get("isScoreStated")
        ),
        (None, None)
    );
}

#[tokio::test]
async fn says_a_finding_was_found_without_comparing_its_version() {
    let uncompared = PublishedFinding {
        is_version_compared: false,
        ..finding(Some("HIGH"), Some("7.8.2"))
    };
    let (_, findings) = get(vec![placement("released/app")], vec![uncompared], DIGEST).await;

    assert_eq!(findings["findings"][0]["isVersionCompared"], json!(false));
}

#[tokio::test]
async fn answers_an_artefact_no_advisory_affects_with_no_findings() {
    let answer = get(vec![placement("released/app")], Vec::new(), DIGEST).await;

    assert_eq!(answer, (StatusCode::OK, json!({ "findings": [] })));
}

#[tokio::test]
async fn answers_an_artefact_the_caller_may_read_nowhere_as_it_answers_an_unknown_one() {
    let unreadable = get(Vec::new(), vec![finding(Some("HIGH"), None)], DIGEST).await;
    let unknown = get(
        vec![placement("released/app")],
        vec![finding(Some("HIGH"), None)],
        UNHELD,
    )
    .await;

    assert_eq!(unreadable, unknown);
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn says_how_many_components_were_not_compared_beside_the_findings() {
    let comparison = Comparison {
        components: 101,
        uncompared: 40,
        uncompared_systems: vec!["Go".to_owned()],
    };

    let answer = get_compared(
        vec![placement("released/app")],
        Vec::new(),
        Some(comparison),
        DIGEST,
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({ "comparison": { "components": 101, "uncompared": 40, "uncomparedSystems": ["Go"] }, "findings": [] })
        )
    );
}

const AMD64: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const ARM64: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

/// Only the amd64 image has findings and components recorded; an image nothing holds is asked
/// nothing about.
struct OfAmd64;

impl ArtefactFindings for OfAmd64 {
    async fn of(&self, _: &str) -> Result<Vec<PublishedFinding>, FindingsUnavailable> {
        Ok(Vec::new())
    }

    async fn of_among(
        &self,
        digests: &[String],
    ) -> Result<HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable> {
        assert_eq!(digests, [AMD64]);
        let found = PublishedFinding {
            advisory: "ALPINE-CVE-2023-42363".to_owned(),
            ..finding(Some("HIGH"), Some("7.8.2"))
        };
        Ok(HashMap::from([(AMD64.to_owned(), vec![found])]))
    }

    async fn matching_of(
        &self,
        _: &str,
    ) -> Result<vauban_intel::contract::Matching, FindingsUnavailable> {
        unreachable!("nothing is matched here")
    }

    async fn matching_among(
        &self,
        _: &[String],
    ) -> Result<HashMap<String, vauban_intel::contract::Matching>, FindingsUnavailable> {
        unreachable!("nothing is matched here")
    }
}

impl ComparedComponents for OfAmd64 {
    async fn comparison(&self, digest: &str) -> Result<Option<Comparison>, FindingsUnavailable> {
        assert_ne!(digest, ARM64);
        Ok((digest == AMD64).then(|| Comparison {
            components: 16,
            uncompared: 0,
            uncompared_systems: Vec::new(),
        }))
    }
}

#[tokio::test]
async fn answers_the_findings_of_each_image_a_multi_arch_image_lists_that_the_caller_may_read() {
    let index = Placement {
        media_type: "application/vnd.oci.image.index.v1+json".to_owned(),
        ..placement("dockerhub/library/alpine")
    };
    let listed = |digest: &str, architecture: &str, variant: Option<&str>, is_held| ListedImage {
        digest: digest.parse().expect("a digest"),
        platform: Some(ListedPlatform {
            os: "linux".to_owned(),
            architecture: architecture.to_owned(),
            variant: variant.map(str::to_owned),
        }),
        is_held,
    };
    let router = artefact_findings_router(ArtefactFindingsApi::new(
        Readable(vec![index]),
        Lists(vec![
            listed(AMD64, "amd64", None, true),
            listed(ARM64, "arm64", Some("v8"), false),
        ]),
        OfAmd64,
        OfAmd64,
        About(vec![("ALPINE-CVE-2023-42363", "CVE-2023-42363")]),
        Session,
    ));

    let answer = answered(router, DIGEST).await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "findings": [],
                "images": [
                    {
                        "digest": AMD64,
                        "platform": "linux/amd64",
                        "isHeld": true,
                        "comparison": { "components": 16, "uncompared": 0, "uncomparedSystems": [] },
                        "findings": [{
                            "advisory": "ALPINE-CVE-2023-42363",
                            "feed": "GHSA",
                            "cve": "CVE-2023-42363",
                            "isFeedSynced": true,
                            "component": "pkg:npm/rxjs@7.8.1",
                            "path": "app/node_modules/rxjs/package.json",
                            "severity": "HIGH",
                            "fixedVersion": "7.8.2",
                            "isVersionCompared": true,
                        }],
                        "links": {
                            "self": { "method": "GET", "href": format!("/api/artefacts/{AMD64}") },
                        },
                    },
                    {
                        "digest": ARM64,
                        "platform": "linux/arm64/v8",
                        "isHeld": false,
                        "findings": [],
                        "links": {},
                    },
                ],
            })
        )
    );
}
