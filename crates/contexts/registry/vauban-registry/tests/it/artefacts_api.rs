//! `/api/artefacts/{digest}`: one artefact, where the caller may read it; and a tag, resolved to
//! the digest it points at; and what a pull of a reference reads.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_composition_contract::{ReadModelError, UndeterminedCompositions};
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_intel_contract::{UncomparedComponents, UncomparedUnavailable};
use vauban_policy_contract::{HeldArtefact, VerdictState, VerdictStates, VerdictStatesUnavailable};
use vauban_registry::application::port::{
    ArtefactQuery, ListCursor, ListedPlacement, Placements, ReadingError, Referred, Repositories,
    RepositoriesError, RepositoryReading, SignaturesUnavailable, SignedArtefacts,
};
use vauban_registry::application::{ListFacts, ReadablePlacements};
use vauban_registry::contract::{
    HeldPackage, MAVEN_POM, NPM_TARBALL, OCI_INDEX_TYPES, Placement, PlacementsError, Pulled,
    PulledPlacements,
};
use vauban_registry::domain::Upstream;
use vauban_registry::domain::{
    Repository, RepositoryId, RepositoryKind, RepositoryName, RepositoryRules, UpstreamOutcome,
    UpstreamStanding,
};
use vauban_registry::infrastructure::http::{ArtefactsApi, artefacts_router};
use vauban_storage::contract::Digest;

const SESSION: &str = "vauban_session=a-live-session";
const ARTEFACTS_ADDRESS: &str = "/api/artefacts";
const DIGEST: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";

fn authority(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn placement(n: u128, repository: &str, tags: &[&str]) -> Placement {
    Placement {
        repository: repository.to_owned(),
        authority: authority(n),
        media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        is_released: false,
        pushed_at: datetime!(2026-12-01 09:00 UTC),
        aged_from: datetime!(2026-12-01 09:00 UTC),
        package: None,
    }
}

fn left_pad(n: u128, repository: &str) -> Placement {
    Placement {
        media_type: NPM_TARBALL.to_owned(),
        package: Some(HeldPackage {
            name: "left-pad".to_owned(),
            version: "1.0.0".to_owned(),
        }),
        ..placement(n, repository, &["latest"])
    }
}

/// A Maven release that holds only its pom.
fn billing_parent(n: u128, repository: &str) -> Placement {
    Placement {
        media_type: MAVEN_POM.to_owned(),
        package: Some(HeldPackage {
            name: "com.acme:billing-parent".to_owned(),
            version: "3".to_owned(),
        }),
        ..placement(n, repository, &[])
    }
}

/// Non-compliant or given up for the digests given, pending for every other; records each batch
/// asked.
#[derive(Clone, Default)]
struct Judging {
    non_compliant: Vec<String>,
    attached: Vec<String>,
    given_up: Vec<String>,
    asked: Arc<Mutex<Vec<usize>>>,
}

/// Says which artefacts' composition is undetermined, and how many it was asked about each time.
#[derive(Clone, Default)]
struct Composed {
    undetermined: Vec<String>,
    asked: Arc<Mutex<Vec<usize>>>,
}

impl UndeterminedCompositions for Composed {
    async fn undetermined_among(&self, digests: &[String]) -> Result<Vec<bool>, ReadModelError> {
        self.asked
            .lock()
            .expect("the record is not poisoned")
            .push(digests.len());
        Ok(digests
            .iter()
            .map(|digest| self.undetermined.contains(digest))
            .collect())
    }
}

/// Says which listed artefacts carry a signature that verifies, and how many it was asked about
/// each time.
#[derive(Clone, Default)]
struct Signed {
    signed: Vec<String>,
    asked: Arc<Mutex<Vec<usize>>>,
}

impl SignedArtefacts for Signed {
    async fn signed_among(
        &self,
        listed: &[ListedPlacement],
    ) -> Result<Vec<bool>, SignaturesUnavailable> {
        self.asked
            .lock()
            .expect("the record is not poisoned")
            .push(listed.len());
        Ok(listed
            .iter()
            .map(|listed| self.signed.contains(&listed.digest.to_string()))
            .collect())
    }
}

impl VerdictStates for Judging {
    async fn of(
        &self,
        held: &[HeldArtefact],
    ) -> Result<Vec<VerdictState>, VerdictStatesUnavailable> {
        self.asked
            .lock()
            .expect("the record is not poisoned")
            .push(held.len());
        Ok(held
            .iter()
            .map(|held| {
                if self.attached.contains(&held.digest) {
                    return VerdictState::Attached;
                }
                if self.non_compliant.contains(&held.digest) {
                    return VerdictState::NonCompliant;
                }
                match self.given_up.contains(&held.digest) {
                    true => VerdictState::GivenUp,
                    false => VerdictState::Pending,
                }
            })
            .collect())
    }
}

/// Where each digest is held, whoever asks.
struct Held(HashMap<String, Vec<Placement>>);

impl Held {
    fn held_as_pom(&self, digest: &Digest, is_pom: bool) -> Vec<Placement> {
        let held = self.0.get(&digest.to_string()).cloned().unwrap_or_default();
        held.into_iter()
            .filter(|placement| (placement.media_type == MAVEN_POM) == is_pom)
            .collect()
    }
}

impl Placements for Held {
    async fn of(&self, digest: &Digest) -> Result<Vec<Placement>, PlacementsError> {
        Ok(self.held_as_pom(digest, false))
    }

    async fn placed_by_pom(&self, digest: &Digest) -> Result<Vec<Placement>, PlacementsError> {
        Ok(self.held_as_pom(digest, true))
    }

    async fn tagged(
        &self,
        repository: &str,
        tag: &str,
    ) -> Result<Option<(Uuid, Digest)>, PlacementsError> {
        Ok(self.0.iter().find_map(|(digest, placements)| {
            placements
                .iter()
                .find(|placement| {
                    placement.repository == repository && placement.tags.iter().any(|t| t == tag)
                })
                .map(|placement| (placement.authority, digest.parse().expect("a digest")))
        }))
    }

    /// Every placement under `authorities`, newest push first, the query aside: what narrows a
    /// list is the database's to answer.
    async fn listed(
        &self,
        authorities: &[Uuid],
        _: &ArtefactQuery,
        after: Option<&ListCursor>,
        limit: u32,
    ) -> Result<Vec<ListedPlacement>, PlacementsError> {
        let mut listed: Vec<ListedPlacement> = self
            .0
            .iter()
            .flat_map(|(digest, placements)| {
                placements.iter().map(|placement| ListedPlacement {
                    digest: digest.parse().expect("a digest"),
                    ecosystem: Ecosystem::Oci,
                    placement: placement.clone(),
                    referred: (placement.media_type == REFERRER).then(|| Referred {
                        subject: DIGEST.parse().expect("a digest"),
                        subject_tags: vec!["1.0".to_owned()],
                        is_subject_held: !placement.tags.contains(&SUBJECT_GONE.to_owned()),
                        artifact_type: Some(RELEASE_NOTES.to_owned()),
                    }),
                })
            })
            .filter(|listed| authorities.contains(&listed.placement.authority))
            .collect();
        listed.sort_by(|a, b| {
            (b.placement.pushed_at, &b.placement.repository)
                .cmp(&(a.placement.pushed_at, &a.placement.repository))
        });
        let skipped = after.map_or(0, |cursor| {
            listed
                .iter()
                .position(|listed| ListCursor::after(listed) == *cursor)
                .map_or(0, |at| at + 1)
        });
        Ok(listed
            .into_iter()
            .skip(skipped)
            .take(limit as usize)
            .collect())
    }
}

/// The repositories declared, found by name.
struct Declared(Vec<Repository>);

impl Repositories for Declared {
    async fn create(&self, _: &Repository) -> Result<(), RepositoriesError> {
        unreachable!("reading an artefact creates nothing")
    }

    async fn find(&self, wanted: &RepositoryName) -> Result<Option<Repository>, RepositoriesError> {
        Ok(self.0.iter().find(|kept| kept.name() == wanted).cloned())
    }

    async fn retained(&self) -> Result<Vec<Repository>, RepositoriesError> {
        unreachable!("reading an artefact applies no retention")
    }

    async fn set_rules(
        &self,
        _: &RepositoryName,
        _: RepositoryRules,
    ) -> Result<(), RepositoriesError> {
        unreachable!("reading an artefact changes no rule")
    }

    async fn listed(&self) -> Result<Vec<Repository>, RepositoriesError> {
        unreachable!("reading an artefact lists nothing")
    }

    async fn record_upstream(
        &self,
        _: RepositoryId,
        _: UpstreamOutcome,
    ) -> Result<(), RepositoriesError> {
        unreachable!("reading an artefact records no upstream outcome")
    }

    async fn upstream_standing(
        &self,
        _: RepositoryId,
    ) -> Result<UpstreamStanding, RepositoriesError> {
        unreachable!("reading an artefact reads no upstream")
    }

    async fn upstream_standings(
        &self,
    ) -> Result<HashMap<RepositoryId, UpstreamStanding>, RepositoriesError> {
        unreachable!("no repository is listed here")
    }

    async fn enable_enforcement(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("reading an artefact enforces nothing")
    }

    async fn disable_enforcement(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("reading an artefact enforces nothing")
    }

    async fn retire(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("nothing is retired here")
    }

    async fn unretire(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("nothing is retired here")
    }

    async fn declare_itself(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("nothing is declared here")
    }

    async fn set_upstream(
        &self,
        _: &RepositoryName,
        _: &Upstream,
    ) -> Result<(), RepositoriesError> {
        unreachable!("no upstream is declared here")
    }

    async fn set_members(
        &self,
        _: &RepositoryName,
        _: &[RepositoryName],
    ) -> Result<(), RepositoriesError> {
        unreachable!("no members are declared here")
    }
}

/// `repository`, enforcing policy on every pull.
fn enforcing(repository: Repository) -> Repository {
    Repository::restore(
        repository.id(),
        repository.name().clone(),
        repository.kind(),
        repository.ecosystem(),
        true,
        repository.upstream().cloned(),
        repository.members().to_vec(),
    )
}

fn declared(n: u128, name: &str, kind: RepositoryKind, members: &[&str]) -> Repository {
    Repository::restore(
        RepositoryId::from_uuid(authority(n)),
        name.parse().expect("a repository name"),
        kind,
        Ecosystem::Oci,
        false,
        match kind {
            RepositoryKind::Remote => {
                Some("registry-1.docker.io/library".parse().expect("an upstream"))
            }
            _ => None,
        },
        members
            .iter()
            .map(|member| member.parse().expect("a member"))
            .collect(),
    )
}

/// The caller may read the authorities given; counts each question asked of it.
#[derive(Clone)]
struct Readable(Vec<Uuid>, Arc<AtomicUsize>);

impl Readable {
    fn of(authorities: Vec<Uuid>) -> Self {
        Self(authorities, Arc::default())
    }

    fn asked(&self) -> usize {
        self.1.load(Ordering::SeqCst)
    }
}

impl RepositoryReading for Readable {
    async fn readable(&self, _: &Caller) -> Result<Vec<RepositoryId>, ReadingError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .0
            .iter()
            .map(|authority| RepositoryId::from_uuid(*authority))
            .collect())
    }

    async fn may_read(&self, _: &Caller, authority: RepositoryId) -> Result<bool, ReadingError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(self.0.contains(&authority.as_uuid()))
    }
}

/// How many components of each digest were not compared with any advisory, and the pages asked of
/// it.
#[derive(Clone, Default)]
struct Uncompared(HashMap<String, u64>, Arc<Mutex<Vec<usize>>>);

impl UncomparedComponents for Uncompared {
    async fn uncompared_among(
        &self,
        digests: &[String],
    ) -> Result<Vec<u64>, UncomparedUnavailable> {
        self.1
            .lock()
            .expect("an unpoisoned record")
            .push(digests.len());
        Ok(digests
            .iter()
            .map(|digest| self.0.get(digest).copied().unwrap_or_default())
            .collect())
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
    held: Vec<Placement>,
    readable: &[u128],
    uri: &str,
) -> (StatusCode, Option<String>, Value) {
    let readable = Readable::of(readable.iter().map(|n| authority(*n)).collect());
    get_declaring(held, Vec::new(), readable, uri).await
}

/// As [`get`], asking `readable` what the caller may read.
async fn get_asking(
    held: Vec<Placement>,
    readable: Readable,
    uri: &str,
) -> (StatusCode, Option<String>, Value) {
    get_declaring(held, Vec::new(), readable, uri).await
}

/// As [`get_asking`], with the repositories `repositories` declared.
async fn get_declaring(
    held: Vec<Placement>,
    repositories: Vec<Repository>,
    readable: Readable,
    uri: &str,
) -> (StatusCode, Option<String>, Value) {
    get_held(
        HashMap::from([(DIGEST.to_owned(), held)]),
        repositories,
        readable,
        uri,
    )
    .await
}

/// As [`get_declaring`], with each digest held where `held` says.
async fn get_held(
    held: HashMap<String, Vec<Placement>>,
    repositories: Vec<Repository>,
    readable: Readable,
    uri: &str,
) -> (StatusCode, Option<String>, Value) {
    get_judged(held, repositories, readable, Judging::default(), uri).await
}

/// As [`get_held`], with each artefact's composition as `composed` says.
async fn list_composed(composed: Composed, uri: &str) -> Value {
    let router = artefacts_router(ArtefactsApi::new(
        ReadablePlacements::new(
            Held(pushed_one_a_minute(250)),
            Declared(Vec::new()),
            Readable::of(vec![authority(1)]),
        ),
        ListFacts {
            verdicts: Judging::default(),
            compositions: composed,
            signatures: Signed::default(),
            comparisons: Uncompared::default(),
        },
        composition_of,
        findings_of,
        provenance_of,
        signatures_of,
        Session,
    ));
    let request = Request::get(uri)
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");
    let response = router.oneshot(request).await.expect("a response");
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    serde_json::from_slice(&body).unwrap_or(Value::Null)
}

/// As [`list_composed`], with the artefacts `signed` says carry a signature that verifies.
async fn list_signed(signed: Signed, uri: &str) -> Value {
    let router = artefacts_router(ArtefactsApi::new(
        ReadablePlacements::new(
            Held(pushed_one_a_minute(250)),
            Declared(Vec::new()),
            Readable::of(vec![authority(1)]),
        ),
        ListFacts {
            verdicts: Judging::default(),
            compositions: Composed::default(),
            signatures: signed,
            comparisons: Uncompared::default(),
        },
        composition_of,
        findings_of,
        provenance_of,
        signatures_of,
        Session,
    ));
    let request = Request::get(uri)
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");
    let response = router.oneshot(request).await.expect("a response");
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    serde_json::from_slice(&body).unwrap_or(Value::Null)
}

/// As [`list_composed`], with the verdicts and the counts of components not compared as given.
async fn list_compared(judging: Judging, uncompared: Uncompared, uri: &str) -> Value {
    let router = artefacts_router(ArtefactsApi::new(
        ReadablePlacements::new(
            Held(pushed_one_a_minute(250)),
            Declared(Vec::new()),
            Readable::of(vec![authority(1)]),
        ),
        ListFacts {
            verdicts: judging,
            compositions: Composed::default(),
            signatures: Signed::default(),
            comparisons: uncompared,
        },
        composition_of,
        findings_of,
        provenance_of,
        signatures_of,
        Session,
    ));
    let request = Request::get(uri)
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");
    let response = router.oneshot(request).await.expect("a response");
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    serde_json::from_slice(&body).unwrap_or(Value::Null)
}

/// As [`get_held`], with each artefact's verdict as `judging` says.
async fn get_judged(
    held: HashMap<String, Vec<Placement>>,
    repositories: Vec<Repository>,
    readable: Readable,
    judging: Judging,
    uri: &str,
) -> (StatusCode, Option<String>, Value) {
    let router = artefacts_router(ArtefactsApi::new(
        ReadablePlacements::new(Held(held), Declared(repositories), readable),
        ListFacts {
            verdicts: judging,
            compositions: Composed::default(),
            signatures: Signed::default(),
            comparisons: Uncompared::default(),
        },
        composition_of,
        findings_of,
        provenance_of,
        signatures_of,
        Session,
    ));
    let request = Request::get(uri)
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");
    let response = router.oneshot(request).await.expect("a response");
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|value| value.to_str().expect("an ASCII location").to_owned());
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (
        status,
        location,
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    )
}

/// Where the composition root says an artefact's composition is answered.
fn composition_of(digest: &str) -> String {
    format!("/composition/of/{digest}")
}

/// Where the composition root says an artefact's findings are answered.
fn findings_of(digest: &str) -> String {
    format!("/findings/of/{digest}")
}

/// Where the composition root says an artefact's provenance is answered.
fn provenance_of(digest: &str) -> String {
    format!("/provenance/of/{digest}")
}

/// Where the composition root says an artefact's signatures are answered.
fn signatures_of(digest: &str) -> String {
    format!("/signatures/of/{digest}")
}

fn artefact_address() -> String {
    format!("/api/artefacts/{DIGEST}")
}

#[tokio::test]
async fn reads_an_artefact_where_it_is_held_with_its_tags() {
    let (status, _, artefact) = get(
        vec![placement(1, "released/app", &["1.4.2", "latest"])],
        &[1],
        &artefact_address(),
    )
    .await;

    assert_eq!(
        (status, artefact),
        (
            StatusCode::OK,
            json!({
                "digest": DIGEST,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "placements": [{
                    "repository": "released/app",
                    "tags": ["1.4.2", "latest"],
                    "isReleased": false,
                    "pushedAt": "2026-12-01T09:00:00Z",
                    "links": {
                        "promotionTargets": {
                            "method": "GET",
                            "href": format!("{}/promotion-targets?from=released/app", artefact_address()),
                        },
                    },
                }],
                "links": {
                    "self": { "method": "GET", "href": artefact_address() },
                    "verdicts": { "method": "GET", "href": format!("{}/verdicts", artefact_address()) },
                    "waivers": { "method": "GET", "href": format!("{}/waivers", artefact_address()) },
                    "composition": { "method": "GET", "href": composition_of(DIGEST) },
                    "findings": { "method": "GET", "href": findings_of(DIGEST) },
                    "provenance": { "method": "GET", "href": provenance_of(DIGEST) },
                    "signatures": { "method": "GET", "href": signatures_of(DIGEST) },
                },
            })
        )
    );
}

#[tokio::test]
async fn says_the_upstream_a_remote_repository_downloaded_it_from() {
    let held = vec![
        placement(1, "dockerhub", &["3"]),
        placement(2, "released/app", &["3"]),
    ];
    let repositories = vec![
        declared(1, "dockerhub", RepositoryKind::Remote, &[]),
        declared(2, "released/app", RepositoryKind::Local, &[]),
    ];
    let readable = Readable::of(vec![authority(1), authority(2)]);

    let (_, _, artefact) = get_declaring(held, repositories, readable, &artefact_address()).await;

    assert_eq!(
        (
            artefact["placements"][0].get("upstream"),
            artefact["placements"][1].get("upstream")
        ),
        (Some(&json!("https://registry-1.docker.io/library")), None)
    );
}

#[tokio::test]
async fn reads_an_npm_tarball_as_the_package_version_it_is_held_as_offering_no_promotion() {
    let (_, _, artefact) = get(vec![left_pad(1, "npm/team")], &[1], &artefact_address()).await;

    assert_eq!(
        artefact["placements"],
        json!([{
            "repository": "npm/team",
            "package": { "name": "left-pad", "version": "1.0.0" },
            "tags": ["latest"],
            "isReleased": false,
            "pushedAt": "2026-12-01T09:00:00Z",
            "links": {},
        }])
    );
}

#[tokio::test]
async fn reads_a_release_that_holds_only_a_pom_offering_nothing_but_itself() {
    let held = vec![billing_parent(1, "maven/releases")];

    let (_, _, artefact) = get(held, &[1], &artefact_address()).await;

    assert_eq!(
        (&artefact["mediaType"], &artefact["links"]),
        (
            &json!(MAVEN_POM),
            &json!({ "self": { "method": "GET", "href": artefact_address() } })
        )
    );
}

#[tokio::test]
async fn answers_a_pom_the_caller_may_not_read_as_an_unknown_digest() {
    let held = vec![billing_parent(2, "maven/releases")];

    let (status, _, _) = get(held, &[1], &artefact_address()).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn lists_only_the_placements_the_caller_may_read() {
    let (_, _, artefact) = get(
        vec![
            placement(1, "released/app", &[]),
            placement(2, "team-b/app", &[]),
        ],
        &[1],
        &artefact_address(),
    )
    .await;

    let repositories: Vec<&str> = artefact["placements"]
        .as_array()
        .expect("placements")
        .iter()
        .map(|placement| placement["repository"].as_str().expect("a repository"))
        .collect();
    assert_eq!(repositories, ["released/app"]);
}

#[tokio::test]
async fn answers_a_caller_who_reads_none_of_its_repositories_as_for_an_unknown_digest() {
    let (unreadable, _, unreadable_problem) = get(
        vec![placement(1, "released/app", &[])],
        &[],
        &artefact_address(),
    )
    .await;
    let (unknown, _, unknown_problem) = get(vec![], &[1], &artefact_address()).await;

    assert_eq!(
        (unreadable, unreadable_problem),
        (StatusCode::NOT_FOUND, unknown_problem.clone())
    );
    assert_eq!(unknown, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn resolves_a_tag_to_the_artefact_it_points_at() {
    let (status, location, _) = get(
        vec![placement(1, "released/app", &["1.4.2"])],
        &[1],
        "/api/artefacts/resolve?repository=released/app&tag=1.4.2",
    )
    .await;

    assert_eq!(
        (status, location),
        (StatusCode::SEE_OTHER, Some(artefact_address()))
    );
}

#[tokio::test]
async fn answers_a_tag_in_a_repository_the_caller_may_not_read_as_an_unknown_tag() {
    let (unreadable, _, unreadable_problem) = get(
        vec![placement(1, "released/app", &["1.4.2"])],
        &[],
        "/api/artefacts/resolve?repository=released/app&tag=1.4.2",
    )
    .await;
    let (unknown, _, unknown_problem) = get(
        vec![placement(1, "released/app", &["1.4.2"])],
        &[1],
        "/api/artefacts/resolve?repository=released/app&tag=9.9.9",
    )
    .await;

    assert_eq!(
        (unreadable, unreadable_problem),
        (StatusCode::NOT_FOUND, unknown_problem)
    );
    assert_eq!(unknown, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn asks_what_the_caller_may_read_once_however_many_repositories_hold_it() {
    let readable = Readable::of(vec![authority(1), authority(2)]);
    let held = (1..=3)
        .map(|n| placement(n, &format!("team-{n}/app"), &[]))
        .collect();

    get_asking(held, readable.clone(), &artefact_address()).await;

    assert_eq!(readable.asked(), 1);
}

#[tokio::test]
async fn asks_what_the_caller_may_read_even_of_a_digest_no_repository_holds() {
    let readable = Readable::of(vec![authority(1)]);

    get_asking(vec![], readable.clone(), &artefact_address()).await;

    assert_eq!(readable.asked(), 1);
}

#[tokio::test]
async fn asks_what_the_caller_may_read_even_of_a_tag_no_repository_holds() {
    let readable = Readable::of(vec![authority(1)]);

    get_asking(
        vec![placement(1, "released/app", &["1.4.2"])],
        readable.clone(),
        "/api/artefacts/resolve?repository=released/app&tag=9.9.9",
    )
    .await;

    assert_eq!(readable.asked(), 1);
}

/// A virtual repository `all` over a remote `hub` and a local `released/app`, declared in that
/// order; a pull through it resolves locals first.
fn grouped() -> Vec<Repository> {
    vec![
        declared(9, "all", RepositoryKind::Virtual, &["hub", "released/app"]),
        declared(2, "hub", RepositoryKind::Remote, &[]),
        declared(1, "released/app", RepositoryKind::Local, &[]),
    ]
}

#[tokio::test]
async fn resolves_a_tag_under_a_virtual_repository_through_its_members_locals_first() {
    const OTHER: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let held = Held(HashMap::from([
        (
            DIGEST.to_owned(),
            vec![placement(1, "released/app", &["1.4.2"])],
        ),
        (OTHER.to_owned(), vec![placement(2, "hub", &["1.4.2"])]),
    ]));
    let router = artefacts_router(ArtefactsApi::new(
        ReadablePlacements::new(
            held,
            Declared(grouped()),
            Readable::of(vec![authority(9), authority(2), authority(1)]),
        ),
        ListFacts {
            verdicts: Judging::default(),
            compositions: Composed::default(),
            signatures: Signed::default(),
            comparisons: Uncompared::default(),
        },
        composition_of,
        findings_of,
        provenance_of,
        signatures_of,
        Session,
    ));
    let request = Request::get("/api/artefacts/resolve?repository=all&tag=1.4.2")
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");

    let response = router.oneshot(request).await.expect("a response");

    assert_eq!(
        (
            response.status(),
            response
                .headers()
                .get(header::LOCATION)
                .map(|value| value.to_str().unwrap().to_owned())
        ),
        (StatusCode::SEE_OTHER, Some(artefact_address()))
    );
}

const HUB_IMAGE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

/// What `all` tagged `1.4.2` resolves to for a caller who may read `readable`: `released/app` and
/// `hub` both tag it, each its own image.
async fn resolved_through_members_for(readable: Vec<uuid::Uuid>) -> (StatusCode, Option<String>) {
    let held = Held(HashMap::from([
        (
            DIGEST.to_owned(),
            vec![placement(1, "released/app", &["1.4.2"])],
        ),
        (HUB_IMAGE.to_owned(), vec![placement(2, "hub", &["1.4.2"])]),
    ]));
    let router = artefacts_router(ArtefactsApi::new(
        ReadablePlacements::new(held, Declared(grouped()), Readable::of(readable)),
        ListFacts {
            verdicts: Judging::default(),
            compositions: Composed::default(),
            signatures: Signed::default(),
            comparisons: Uncompared::default(),
        },
        composition_of,
        findings_of,
        provenance_of,
        signatures_of,
        Session,
    ));
    let request = Request::get("/api/artefacts/resolve?repository=all&tag=1.4.2")
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");
    let response = router.oneshot(request).await.expect("a response");
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|value| value.to_str().expect("an ASCII location").to_owned());
    (response.status(), location)
}

#[tokio::test]
async fn resolves_a_tag_under_a_virtual_repository_through_the_members_the_caller_may_read() {
    let resolved = resolved_through_members_for(vec![authority(9), authority(2)]).await;

    assert_eq!(
        resolved,
        (
            StatusCode::SEE_OTHER,
            Some(format!("/api/artefacts/{HUB_IMAGE}"))
        )
    );
}

#[tokio::test]
async fn resolves_no_tag_under_a_virtual_repository_whose_members_the_caller_may_not_read() {
    let (status, _) = resolved_through_members_for(vec![authority(9)]).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_a_tag_under_a_virtual_repository_the_caller_may_not_read_as_an_unknown_tag() {
    let (status, _, _) = get_declaring(
        vec![placement(1, "released/app", &["1.4.2"])],
        grouped(),
        Readable::of(vec![authority(1)]),
        "/api/artefacts/resolve?repository=all&tag=1.4.2",
    )
    .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn resolves_a_tag_at_a_path_below_a_virtual_repository_as_a_pull_does() {
    let (status, location, _) = get_declaring(
        vec![placement(2, "hub/library/nginx", &["1.27"])],
        grouped(),
        Readable::of(vec![authority(9), authority(2)]),
        "/api/artefacts/resolve?repository=all/library/nginx&tag=1.27",
    )
    .await;

    assert_eq!(
        (status, location),
        (StatusCode::SEE_OTHER, Some(artefact_address()))
    );
}

/// What a pull of `reference` from `repository` reads, for a caller who may read `readable`,
/// with `declared` declared and `held` where each digest is held.
async fn pulled_among(
    declared: Vec<Repository>,
    held: Vec<Placement>,
    readable: &[u128],
    repository: &str,
    reference: &str,
) -> Option<Pulled> {
    let placements = ReadablePlacements::new(
        Held(HashMap::from([(DIGEST.to_owned(), held)])),
        Declared(declared),
        Readable::of(readable.iter().map(|n| authority(*n)).collect()),
    );
    let caller = Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)));
    placements
        .pulled(&caller, repository, reference)
        .await
        .expect("placements read")
}

/// As [`pulled_among`], with the repositories of [`grouped`] declared.
async fn pulled(
    held: Vec<Placement>,
    readable: &[u128],
    repository: &str,
    reference: &str,
) -> Option<Pulled> {
    pulled_among(grouped(), held, readable, repository, reference).await
}

/// Read from `named`, with policy enforced on it in the places given.
fn read_from(named: Placement, enforced_in: Vec<Placement>) -> Option<Pulled> {
    Some(Pulled {
        digest: DIGEST.parse().expect("a digest"),
        named,
        enforced_in,
    })
}

/// `held`, named and authorised as the virtual repository `name` under authority 9.
fn named(name: &str, held: &Placement) -> Placement {
    Placement {
        repository: name.to_owned(),
        authority: authority(9),
        ..held.clone()
    }
}

#[tokio::test]
async fn reads_a_pull_by_tag_from_the_repository_holding_it() {
    let held = placement(1, "released/app", &["1.4.2"]);

    let read = pulled(vec![held.clone()], &[1], "released/app", "1.4.2").await;

    assert_eq!(read, read_from(held, vec![]));
}

#[tokio::test]
async fn reads_nothing_of_a_digest_held_only_in_another_repository() {
    let held = placement(1, "released/app", &["1.4.2"]);

    let read = pulled(vec![held], &[1, 2], "hub", DIGEST).await;

    assert_eq!(read, None);
}

#[tokio::test]
async fn reads_a_pull_through_a_virtual_repository_from_the_member_answering_in_its_name() {
    let held = placement(1, "released/app", &["1.4.2"]);

    let read = pulled(vec![held.clone()], &[9, 1], "all", "1.4.2").await;

    assert_eq!(read, read_from(named("all", &held), vec![]));
}

#[tokio::test]
async fn reads_a_pull_by_digest_through_a_virtual_repository_as_by_tag() {
    let held = placement(1, "released/app", &["1.4.2"]);

    let by_digest = pulled(vec![held.clone()], &[9, 1], "all", DIGEST).await;
    let by_tag = pulled(vec![held], &[9, 1], "all", "1.4.2").await;

    assert_eq!(by_digest, by_tag);
}

#[tokio::test]
async fn reads_a_pull_at_a_path_below_a_virtual_repository_from_the_member_answering() {
    let held = placement(2, "hub/library/nginx", &["1.27"]);

    let read = pulled(vec![held.clone()], &[9, 2], "all/library/nginx", "1.27").await;

    assert_eq!(read, read_from(named("all/library/nginx", &held), vec![]));
}

/// `all` over `released/app` alone, each enforcing policy as `enforced` says.
fn over_one_member(enforced: [bool; 2]) -> Vec<Repository> {
    let declared = [
        declared(9, "all", RepositoryKind::Virtual, &["released/app"]),
        declared(1, "released/app", RepositoryKind::Local, &[]),
    ];
    declared
        .into_iter()
        .zip(enforced)
        .map(|(repository, is_enforced)| match is_enforced {
            true => enforcing(repository),
            false => repository,
        })
        .collect()
}

#[tokio::test]
async fn enforces_policy_on_a_pull_through_a_virtual_repository_in_the_member_while_it_enforces() {
    let held = placement(1, "released/app", &["1.4.2"]);

    let read = pulled_among(
        over_one_member([false, true]),
        vec![held.clone()],
        &[9, 1],
        "all",
        "1.4.2",
    )
    .await;

    assert_eq!(read, read_from(named("all", &held), vec![held]));
}

#[tokio::test]
async fn enforces_policy_on_a_pull_in_the_virtual_repository_then_the_member_when_both_enforce() {
    let held = placement(1, "released/app", &["1.4.2"]);

    let read = pulled_among(
        over_one_member([true, true]),
        vec![held.clone()],
        &[9, 1],
        "all",
        "1.4.2",
    )
    .await;

    assert_eq!(
        read,
        read_from(named("all", &held), vec![named("all", &held), held])
    );
}

#[tokio::test]
async fn enforces_policy_on_a_pull_from_a_repository_that_enforces_it() {
    let held = placement(1, "released/app", &["1.4.2"]);

    let read = pulled_among(
        over_one_member([false, true]),
        vec![held.clone()],
        &[1],
        "released/app",
        "1.4.2",
    )
    .await;

    assert_eq!(read, read_from(held.clone(), vec![held]));
}

#[tokio::test]
async fn reads_nothing_through_a_virtual_repository_whose_answering_member_the_caller_may_not_read()
{
    let held = placement(1, "released/app", &["1.4.2"]);

    let read = pulled(vec![held], &[9], "all", "1.4.2").await;

    assert_eq!(read, None);
}

#[tokio::test]
async fn reads_nothing_through_a_virtual_repository_the_caller_may_not_read() {
    let held = placement(1, "released/app", &["1.4.2"]);

    let read = pulled(vec![held], &[1], "all", "1.4.2").await;

    assert_eq!(read, None);
}

#[tokio::test]
async fn reads_nothing_of_a_tag_no_remote_member_has_fetched_yet() {
    let read = pulled(Vec::new(), &[9, 2], "all/library/nginx", "1.27").await;

    assert_eq!(read, None);
}

/// `count` artefacts in `released/app`, under authority 1, each pushed a minute after the last.
fn pushed_one_a_minute(count: u16) -> HashMap<String, Vec<Placement>> {
    (0..count)
        .map(|n| {
            let placement = Placement {
                pushed_at: datetime!(2026-12-01 09:00 UTC) + time::Duration::minutes(n.into()),
                ..placement(1, "released/app", &[])
            };
            (format!("sha256:{n:064x}"), vec![placement])
        })
        .collect()
}

async fn list(held: HashMap<String, Vec<Placement>>, readable: &[u128], uri: &str) -> Value {
    let readable = Readable::of(readable.iter().map(|n| authority(*n)).collect());
    get_held(held, Vec::new(), readable, uri).await.2
}

#[tokio::test]
async fn lists_each_artefact_in_each_repository_the_caller_may_read() {
    let held = HashMap::from([(
        DIGEST.to_owned(),
        vec![
            placement(1, "released/app", &["1.4.2"]),
            placement(2, "team/app", &["main"]),
        ],
    )]);

    let listed = list(held, &[1], ARTEFACTS_ADDRESS).await;

    assert_eq!(
        listed,
        json!({
            "artefacts": [{
                "digest": DIGEST,
                "repository": "released/app",
                "ecosystem": "oci",
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "tags": ["1.4.2"],
                "isReleased": false,
                "pushedAt": "2026-12-01T09:00:00Z",
                "verdict": "pending",
                "links": { "self": { "method": "GET", "href": artefact_address() } },
            }],
        })
    );
}

#[tokio::test]
async fn lists_an_npm_tarball_as_the_package_version_it_is_held_as() {
    let held = HashMap::from([(DIGEST.to_owned(), vec![left_pad(1, "npm/team")])]);

    let listed = list(held, &[1], ARTEFACTS_ADDRESS).await;

    assert_eq!(
        listed["artefacts"][0]["package"],
        json!({ "name": "left-pad", "version": "1.0.0" })
    );
}

#[tokio::test]
async fn offers_the_next_page_once_a_page_is_full() {
    let first = list(pushed_one_a_minute(51), &[1], ARTEFACTS_ADDRESS).await;

    let next = first["next"]["href"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let second = list(pushed_one_a_minute(51), &[1], &next).await;

    assert_eq!(
        (
            first["artefacts"].as_array().map(Vec::len),
            second["artefacts"][0]["digest"].clone(),
            second.get("next"),
        ),
        (Some(50), json!(format!("sha256:{:064x}", 0)), None)
    );
}

#[tokio::test]
async fn refuses_a_page_it_did_not_offer() {
    let readable = Readable::of(vec![authority(1)]);

    let (status, _, _) = get_held(
        pushed_one_a_minute(1),
        Vec::new(),
        readable,
        "/api/artefacts?after=not-a-page",
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn refuses_an_ecosystem_it_does_not_know() {
    let readable = Readable::of(vec![authority(1)]);

    let (status, _, _) = get_held(
        pushed_one_a_minute(1),
        Vec::new(),
        readable,
        "/api/artefacts?ecosystem=cobol",
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// A media type the fake list reads as a referrer's, as the database lists one held as a referrer.
const REFERRER: &str = "application/vnd.example.held-as-a-referrer";
/// A tag the fake list reads as its referrer's subject being no longer held.
const SUBJECT_GONE: &str = "subject-gone";
/// The artifact type the fake list's referrers state.
const RELEASE_NOTES: &str = "application/vnd.example.release-notes";

/// `count` artefacts pushed one a minute, of which all but the oldest `images` are referrers.
fn referrers_pushed_after(images: u16, count: u16) -> HashMap<String, Vec<Placement>> {
    let mut held = pushed_one_a_minute(count);
    for n in images..count {
        for placement in held.get_mut(&digest_pushed(n)).expect("pushed") {
            placement.media_type = REFERRER.to_owned();
        }
    }
    held
}

fn digest_pushed(n: u16) -> String {
    format!("sha256:{n:064x}")
}

async fn list_judged(held: HashMap<String, Vec<Placement>>, judging: Judging, uri: &str) -> Value {
    let readable = Readable::of(vec![authority(1)]);
    get_judged(held, Vec::new(), readable, judging, uri).await.2
}

#[tokio::test]
async fn lists_a_release_that_holds_only_a_pom_as_nothing_to_judge_and_asks_no_verdict_of_it() {
    let held = HashMap::from([(DIGEST.to_owned(), vec![billing_parent(1, "maven/releases")])]);
    let judging = Judging::default();

    let listed = list_judged(held, judging.clone(), ARTEFACTS_ADDRESS).await;

    assert_eq!(
        (
            &listed["artefacts"][0]["verdict"],
            judging.asked.lock().expect("a record").iter().sum()
        ),
        (&json!("nothing-to-judge"), 0)
    );
}

#[tokio::test]
async fn gives_each_artefact_its_own_verdict_beside_a_release_that_holds_only_a_pom() {
    let mut held = pushed_one_a_minute(3);
    held.insert(DIGEST.to_owned(), vec![billing_parent(1, "maven/releases")]);
    let judging = Judging {
        non_compliant: vec![digest_pushed(2)],
        ..Judging::default()
    };

    let listed = list_judged(held, judging, ARTEFACTS_ADDRESS).await;

    let refused: Vec<&Value> = listed["artefacts"]
        .as_array()
        .expect("artefacts")
        .iter()
        .filter(|artefact| artefact["verdict"] == "non-compliant")
        .map(|artefact| &artefact["digest"])
        .collect();
    assert_eq!(refused, [&json!(digest_pushed(2))]);
}

#[tokio::test]
async fn lists_no_release_that_holds_only_a_pom_among_the_pending() {
    let held = HashMap::from([(DIGEST.to_owned(), vec![billing_parent(1, "maven/releases")])]);

    let listed = list(held, &[1], "/api/artefacts?verdict=pending").await;

    assert_eq!(listed["artefacts"], json!([]));
}

#[tokio::test]
async fn lists_only_the_artefacts_whose_verdict_is_the_one_asked() {
    let judging = Judging {
        non_compliant: vec![digest_pushed(1)],
        ..Judging::default()
    };

    let listed = list_judged(
        pushed_one_a_minute(3),
        judging,
        "/api/artefacts?verdict=non-compliant",
    )
    .await;

    assert_eq!(
        (
            listed["artefacts"].as_array().map(Vec::len),
            &listed["artefacts"][0]["verdict"]
        ),
        (Some(1), &json!("non-compliant"))
    );
}

#[tokio::test]
async fn lists_an_artefact_whose_evaluation_was_given_up_as_unevaluable() {
    let judging = Judging {
        given_up: vec![digest_pushed(1)],
        ..Judging::default()
    };

    let listed = list_judged(
        pushed_one_a_minute(3),
        judging,
        "/api/artefacts?verdict=unevaluable",
    )
    .await;

    assert_eq!(
        (
            listed["artefacts"].as_array().map(Vec::len),
            &listed["artefacts"][0]["verdict"]
        ),
        (Some(1), &json!("unevaluable"))
    );
}

fn index_beside_an_image() -> HashMap<String, Vec<Placement>> {
    let mut held = pushed_one_a_minute(2);
    for placement in held.get_mut(&digest_pushed(1)).expect("it is held") {
        placement.media_type = OCI_INDEX_TYPES[0].to_owned();
    }
    held
}

#[tokio::test]
async fn lists_an_index_as_judged_image_by_image_whatever_verdict_was_kept_of_it() {
    let judging = Judging {
        given_up: vec![digest_pushed(1)],
        ..Judging::default()
    };

    let listed = list_judged(
        index_beside_an_image(),
        judging,
        "/api/artefacts?verdict=judged-by-image",
    )
    .await;

    assert_eq!(
        (
            listed["artefacts"].as_array().map(Vec::len),
            &listed["artefacts"][0]["digest"]
        ),
        (Some(1), &json!(digest_pushed(1)))
    );
}

#[tokio::test]
async fn lists_no_index_among_what_was_not_evaluated() {
    let judging = Judging {
        given_up: vec![digest_pushed(1)],
        ..Judging::default()
    };

    let listed = list_judged(
        index_beside_an_image(),
        judging,
        "/api/artefacts?verdict=unevaluable",
    )
    .await;

    assert_eq!(listed["artefacts"], json!([]));
}

#[tokio::test]
async fn answers_a_page_short_of_fifty_with_the_next_when_the_scan_stops_before_the_end() {
    let judging = Judging {
        non_compliant: vec![digest_pushed(0)],
        ..Judging::default()
    };

    let first = list_judged(
        pushed_one_a_minute(250),
        judging.clone(),
        "/api/artefacts?verdict=non-compliant",
    )
    .await;
    let next = first["next"]["href"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let second = list_judged(pushed_one_a_minute(250), judging, &next).await;

    assert_eq!(
        (
            first["artefacts"].as_array().map(Vec::len),
            second["artefacts"][0]["digest"].clone(),
        ),
        (Some(0), json!(digest_pushed(0)))
    );
}

#[tokio::test]
async fn asks_the_verdicts_once_for_each_page_read() {
    let judging = Judging::default();

    list_judged(
        pushed_one_a_minute(250),
        judging.clone(),
        "/api/artefacts?verdict=compliant",
    )
    .await;

    assert_eq!(
        *judging.asked.lock().expect("the record is not poisoned"),
        vec![50; 4]
    );
}

#[tokio::test]
async fn refuses_a_verdict_it_does_not_know() {
    let readable = Readable::of(vec![authority(1)]);

    let (status, _, _) = get_held(
        pushed_one_a_minute(1),
        Vec::new(),
        readable,
        "/api/artefacts?verdict=excellent",
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn lists_only_the_artefacts_whose_composition_is_undetermined() {
    let composed = Composed {
        undetermined: vec![digest_pushed(249)],
        ..Composed::default()
    };

    let listed = list_composed(composed, "/api/artefacts?composition=undetermined").await;

    assert_eq!(
        (
            listed["artefacts"].as_array().map(Vec::len),
            &listed["artefacts"][0]["digest"]
        ),
        (Some(1), &json!(digest_pushed(249)))
    );
}

#[tokio::test]
async fn asks_the_compositions_once_for_each_page_read_and_at_most_four() {
    let composed = Composed::default();

    list_composed(composed.clone(), "/api/artefacts?composition=undetermined").await;

    assert_eq!(
        *composed.asked.lock().expect("the record is not poisoned"),
        vec![50; 4]
    );
}

#[tokio::test]
async fn asks_no_composition_of_a_list_not_narrowed_by_it() {
    let composed = Composed::default();

    list_composed(composed.clone(), "/api/artefacts").await;

    assert!(
        composed
            .asked
            .lock()
            .expect("the record is not poisoned")
            .is_empty()
    );
}

#[tokio::test]
async fn refuses_a_composition_it_does_not_narrow_by() {
    let listed = list_composed(Composed::default(), "/api/artefacts?composition=complete").await;

    assert_eq!(listed["type"], "urn:vauban:problem:artefacts-query-invalid");
}

#[tokio::test]
async fn says_how_many_it_passed_over_as_not_judged_yet_on_a_page_narrowed_by_verdict() {
    let judging = Judging {
        non_compliant: vec![digest_pushed(1)],
        ..Judging::default()
    };

    let listed = list_judged(
        pushed_one_a_minute(3),
        judging,
        "/api/artefacts?verdict=non-compliant",
    )
    .await;

    assert_eq!(listed["pendingLeftOut"], json!(2));
}

#[tokio::test]
async fn passes_over_nothing_as_not_judged_yet_when_pending_is_the_verdict_asked() {
    let listed = list_judged(
        pushed_one_a_minute(3),
        Judging::default(),
        "/api/artefacts?verdict=pending",
    )
    .await;

    assert_eq!(listed.get("pendingLeftOut"), None);
}

#[tokio::test]
async fn passes_over_no_release_that_holds_only_a_pom_as_not_judged_yet() {
    let held = HashMap::from([(DIGEST.to_owned(), vec![billing_parent(1, "maven/releases")])]);

    let listed = list(held, &[1], "/api/artefacts?verdict=compliant").await;

    assert_eq!(
        (&listed["artefacts"], listed.get("pendingLeftOut")),
        (&json!([]), None)
    );
}

#[tokio::test]
async fn passes_over_nothing_as_not_judged_yet_on_a_page_not_narrowed() {
    let listed = list_judged(pushed_one_a_minute(3), Judging::default(), "/api/artefacts").await;

    assert_eq!(listed.get("pendingLeftOut"), None);
}

#[tokio::test]
async fn lists_only_the_artefacts_carrying_a_signature_that_verifies() {
    let signed = Signed {
        signed: vec![digest_pushed(249)],
        ..Signed::default()
    };

    let listed = list_signed(signed, "/api/artefacts?signed=true").await;

    assert_eq!(
        (
            listed["artefacts"].as_array().map(Vec::len),
            &listed["artefacts"][0]["digest"]
        ),
        (Some(1), &json!(digest_pushed(249)))
    );
}

#[tokio::test]
async fn names_the_signed_narrowing_again_in_the_next_page() {
    let listed = list_signed(Signed::default(), "/api/artefacts?signed=true").await;

    assert!(
        listed["next"]["href"]
            .as_str()
            .is_some_and(|next| next.starts_with("/api/artefacts?signed=true&after=")),
        "{listed}"
    );
}

#[tokio::test]
async fn asks_no_signature_of_a_list_not_narrowed_by_it() {
    let signed = Signed::default();

    list_signed(signed.clone(), "/api/artefacts").await;

    assert!(
        signed
            .asked
            .lock()
            .expect("the record is not poisoned")
            .is_empty()
    );
}

#[tokio::test]
async fn names_the_filter_it_refuses_beside_one_it_knows() {
    let listed = list_signed(
        Signed::default(),
        "/api/artefacts?ecosystem=oci&verdict=foo",
    )
    .await;

    assert_eq!(listed["type"], "urn:vauban:problem:artefacts-query-invalid");
    assert_eq!(listed["filters"], json!(["verdict"]));
}

#[tokio::test]
async fn names_every_filter_it_refuses() {
    let listed = list_signed(Signed::default(), "/api/artefacts?verdict=foo&signed=yes").await;

    assert_eq!(listed["filters"], json!(["verdict", "signed"]));
}

#[tokio::test]
async fn names_no_filter_when_refusing_a_page_it_did_not_offer() {
    let listed = list_signed(Signed::default(), "/api/artefacts?after=nowhere").await;

    assert_eq!(listed["type"], "urn:vauban:problem:artefacts-query-invalid");
    assert!(listed.get("filters").is_none());
}

#[tokio::test]
async fn refuses_a_signed_narrowing_other_than_true() {
    let listed = list_signed(Signed::default(), "/api/artefacts?signed=yes").await;

    assert_eq!(listed["type"], "urn:vauban:problem:artefacts-query-invalid");
}

#[tokio::test]
async fn passes_over_no_unsigned_artefact_as_not_judged_yet() {
    let listed = list_signed(
        Signed::default(),
        "/api/artefacts?signed=true&verdict=compliant",
    )
    .await;

    assert_eq!(listed.get("pendingLeftOut"), None);
}

#[tokio::test]
async fn a_listed_artefact_says_how_many_of_its_components_were_not_compared_and_nothing_of_none() {
    let uncompared = Uncompared(HashMap::from([(digest_pushed(249), 19)]), Arc::default());

    let page = list_compared(Judging::default(), uncompared, "/api/artefacts").await;

    assert_eq!(
        (
            page["artefacts"][0].get("uncompared"),
            page["artefacts"][1].get("uncompared")
        ),
        (Some(&json!(19)), None)
    );
}

#[tokio::test]
async fn a_narrowed_list_counts_only_the_artefacts_it_shows_and_once() {
    let judging = Judging {
        non_compliant: vec![digest_pushed(249), digest_pushed(120)],
        ..Judging::default()
    };
    let uncompared = Uncompared::default();

    list_compared(
        judging,
        uncompared.clone(),
        "/api/artefacts?verdict=non-compliant",
    )
    .await;

    assert_eq!(*uncompared.1.lock().expect("an unpoisoned record"), [2]);
}

#[tokio::test]
async fn names_the_next_page_when_every_referrer_read_is_attached_to_its_image() {
    let judging = Judging {
        attached: (50..250).map(digest_pushed).collect(),
        ..Judging::default()
    };

    let first = list_judged(
        referrers_pushed_after(50, 250),
        judging.clone(),
        ARTEFACTS_ADDRESS,
    )
    .await;
    let next = first["next"]["href"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let second = list_judged(referrers_pushed_after(50, 250), judging, &next).await;

    assert_eq!(
        (
            first["artefacts"].as_array().map(Vec::len),
            second["artefacts"].as_array().map(Vec::len),
        ),
        (Some(0), Some(50))
    );
}

#[tokio::test]
async fn says_what_a_listed_referrer_is_about_and_the_type_it_states() {
    let listed = list_judged(
        referrers_pushed_after(1, 2),
        Judging::default(),
        ARTEFACTS_ADDRESS,
    )
    .await;

    assert_eq!(
        (
            &listed["artefacts"][0]["referred"],
            &listed["artefacts"][1].get("referred"),
        ),
        (
            &json!({
                "subject": {
                    "digest": DIGEST,
                    "tags": ["1.0"],
                    "links": { "self": { "method": "GET", "href": format!("/api/artefacts/{DIGEST}") } },
                },
                "artifactType": RELEASE_NOTES,
            }),
            &None
        )
    );
}

#[tokio::test]
async fn offers_no_way_to_a_referrer_s_subject_its_repository_no_longer_holds() {
    let mut held = referrers_pushed_after(0, 1);
    for placement in held.get_mut(&digest_pushed(0)).expect("pushed") {
        placement.tags = vec![SUBJECT_GONE.to_owned()];
    }

    let listed = list_judged(held, Judging::default(), ARTEFACTS_ADDRESS).await;

    assert_eq!(
        listed["artefacts"][0]["referred"]["subject"].get("links"),
        None
    );
}
