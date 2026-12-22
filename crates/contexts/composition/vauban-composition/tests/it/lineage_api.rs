//! `/api/lineage`: which artefacts contain a component, at which paths, and whether each is
//! released or quarantined; only what the caller may read, a page at a time.

use std::collections::{HashMap, HashSet};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_composition::application::port::{CompositionRecords, ReadingError, RepositoryReading};
use vauban_composition::contract::{CompositionQuality, Licence};
use vauban_composition::domain::{Component, Composition, Occurrence, PackageType};
use vauban_composition::infrastructure::http::{self, LineageApi};
use vauban_composition::infrastructure::{PostgresCompositionRecords, PostgresLineage};
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_registry::contract::{ArtefactHoldings, Holding, HoldingsError};
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const SESSION: &str = "__Host-vauban_session=reader";
const PAGE: usize = 100;

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn reader() -> PrincipalId {
    PrincipalId::from_uuid(uuid::Uuid::from_u128(7))
}

/// The session cookie [`SESSION`] names the reader; nothing else names anyone.
struct ReaderSession;

impl Sessions for ReaderSession {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION).then(|| Caller::unscoped(reader())))
    }
}

/// Who may read which repositories, by principal and authority; nobody reads anything else.
struct Readable(HashSet<(uuid::Uuid, uuid::Uuid)>);

impl RepositoryReading for Readable {
    async fn may_read(&self, caller: &Caller, authority: uuid::Uuid) -> Result<bool, ReadingError> {
        Ok(self.0.contains(&(caller.principal().as_uuid(), authority)))
    }
}

/// Which repositories hold each artefact, as the registry would say.
#[derive(Default)]
struct Held(HashMap<String, Vec<Holding>>);

impl ArtefactHoldings for Held {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        Ok(digests
            .iter()
            .flat_map(|digest| self.0.get(&digest.to_string()).cloned().unwrap_or_default())
            .collect())
    }
}

struct Repository {
    id: uuid::Uuid,
    name: String,
    is_released: bool,
}

fn repository(is_released: bool) -> Repository {
    let id = uuid::Uuid::now_v7();
    Repository {
        id,
        name: format!("lineage/{}", id.simple()),
        is_released,
    }
}

struct Install {
    pool: PgPool,
    held: Held,
    readable: HashSet<(uuid::Uuid, uuid::Uuid)>,
}

impl Install {
    async fn new() -> Self {
        Self {
            pool: pool().await,
            held: Held::default(),
            readable: HashSet::new(),
        }
    }

    fn readable(mut self, repository: &Repository) -> Self {
        self.readable.insert((reader().as_uuid(), repository.id));
        self
    }

    fn anonymously_readable(mut self, repository: &Repository) -> Self {
        self.readable
            .insert((PrincipalId::ANONYMOUS.as_uuid(), repository.id));
        self
    }

    /// Records an artefact holding `component` at each of `paths`, held by `repositories`.
    async fn artefact(
        &mut self,
        component: &Component,
        paths: &[String],
        repositories: &[&Repository],
    ) -> String {
        let artefact = digest();
        let composition = Composition {
            quality: CompositionQuality::Complete,
            occurrences: paths
                .iter()
                .map(|path| Occurrence {
                    component: component.clone(),
                    path: path.clone(),
                    layer: digest(),
                })
                .collect(),
        };
        PostgresCompositionRecords::new(self.pool.clone())
            .record(
                "library/app",
                crate::support::IMAGE_MANIFEST,
                &artefact,
                &composition,
                None,
            )
            .await
            .expect("the composition is recorded");
        let holdings = repositories
            .iter()
            .map(|repository| Holding {
                digest: artefact.clone(),
                repository: repository.name.clone(),
                authority: repository.id,
                is_released: repository.is_released,
                pushed_at: time::OffsetDateTime::UNIX_EPOCH,
            })
            .collect();
        self.held.0.insert(artefact.to_string(), holdings);
        artefact.to_string()
    }

    async fn get(self, uri: &str, cookie: Option<&str>) -> (StatusCode, Value) {
        let api = LineageApi::new(
            PostgresLineage::new(self.pool.clone()),
            self.held,
            Readable(self.readable),
            ReaderSession,
        );
        let mut request = Request::get(uri);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        let response = http::lineage_router(api)
            .oneshot(request.body(Body::empty()).expect("a request"))
            .await
            .expect("a response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}

fn digest() -> Digest {
    format!("sha256:{:064x}", uuid::Uuid::now_v7().as_u128())
        .parse()
        .expect("a digest")
}

fn npm(version: &str) -> Component {
    Component {
        package_type: PackageType::Npm,
        namespace: None,
        name: format!("lineage-{}", uuid::Uuid::now_v7().simple()),
        version: version.to_owned(),
        architecture: None,
        distro: None,
        licence: Licence::Undetermined,
        source: None,
    }
}

fn paths(count: usize) -> Vec<String> {
    (0..count)
        .map(|index| format!("app/{index:03}/package.json"))
        .collect()
}

fn lookup(purl: &str) -> String {
    let encoded: String = purl
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' => {
                (byte as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect();
    format!("/api/lineage?purl={encoded}")
}

fn artefacts_listed(body: &Value) -> Vec<String> {
    body["placements"]
        .as_array()
        .expect("placements")
        .iter()
        .map(|placement| {
            placement["artefact"]
                .as_str()
                .expect("an artefact")
                .to_owned()
        })
        .collect()
}

#[tokio::test]
async fn answers_each_placement_with_its_path_and_the_repositories_holding_it_released_or_not() {
    let released = repository(true);
    let quarantine = repository(false);
    let mut install = Install::new()
        .await
        .readable(&released)
        .readable(&quarantine);
    let rxjs = npm("7.8.1");
    let image = install
        .artefact(&rxjs, &paths(1), &[&released, &quarantine])
        .await;

    let (status, body) = install.get(&lookup(&rxjs.purl()), Some(SESSION)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["placements"],
        json!([{
            "artefact": image,
            "component": rxjs.purl(),
            "path": "app/000/package.json",
            "repositories": [
                { "name": released.name, "state": "released" },
                { "name": quarantine.name, "state": "quarantined" },
            ],
        }])
    );
}

#[tokio::test]
async fn hides_artefacts_held_only_in_repositories_the_caller_may_not_read() {
    let hidden = repository(true);
    let mut install = Install::new().await;
    let rxjs = npm("7.8.1");
    install.artefact(&rxjs, &paths(1), &[&hidden]).await;

    let (_, body) = install.get(&lookup(&rxjs.purl()), Some(SESSION)).await;

    assert_eq!(body, json!({ "placements": [] }));
}

#[tokio::test]
async fn names_only_the_repositories_the_caller_may_read() {
    let visible = repository(false);
    let hidden = repository(true);
    let mut install = Install::new().await.readable(&visible);
    let rxjs = npm("7.8.1");
    install
        .artefact(&rxjs, &paths(1), &[&visible, &hidden])
        .await;

    let (_, body) = install.get(&lookup(&rxjs.purl()), Some(SESSION)).await;

    assert_eq!(
        body["placements"][0]["repositories"],
        json!([{ "name": visible.name, "state": "quarantined" }])
    );
}

#[tokio::test]
async fn hides_an_artefact_no_repository_holds_any_more() {
    let mut install = Install::new().await;
    let rxjs = npm("7.8.1");
    install.artefact(&rxjs, &paths(1), &[]).await;

    let (_, body) = install.get(&lookup(&rxjs.purl()), Some(SESSION)).await;

    assert_eq!(body, json!({ "placements": [] }));
}

#[tokio::test]
async fn a_long_answer_comes_in_pages_each_leading_to_the_next() {
    let visible = repository(false);
    let mut install = Install::new().await.readable(&visible);
    let tslib = npm("2.6.2");
    install
        .artefact(&tslib, &paths(PAGE + 1), &[&visible])
        .await;

    let (_, first) = install.get(&lookup(&tslib.purl()), Some(SESSION)).await;

    assert_eq!(first["placements"].as_array().map(Vec::len), Some(PAGE));
    assert_eq!(first["next"]["method"], "GET");
}

#[tokio::test]
async fn following_next_answers_the_rest() {
    let visible = repository(false);
    let mut install = Install::new().await.readable(&visible);
    let tslib = npm("2.6.2");
    install
        .artefact(&tslib, &paths(PAGE + 1), &[&visible])
        .await;
    let pool = install.pool.clone();
    let held = std::mem::take(&mut install.held);
    let readable = install.readable.clone();

    let (_, first) = install.get(&lookup(&tslib.purl()), Some(SESSION)).await;
    let next = first["next"]["href"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let rest = Install {
        pool,
        held,
        readable,
    };
    let (_, second) = rest.get(&next, Some(SESSION)).await;

    assert_eq!(
        (second["placements"][0]["path"].clone(), second.get("next")),
        (json!("app/100/package.json"), None)
    );
}

#[tokio::test]
async fn a_page_emptied_by_hiding_still_leads_to_the_next() {
    let hidden = repository(true);
    let visible = repository(false);
    let mut install = Install::new().await.readable(&visible);
    let tslib = npm("2.6.2");
    install.artefact(&tslib, &paths(PAGE), &[&hidden]).await;
    let shown = install.artefact(&tslib, &paths(1), &[&visible]).await;
    let pool = install.pool.clone();
    let held = std::mem::take(&mut install.held);
    let readable = install.readable.clone();

    let (_, first) = install.get(&lookup(&tslib.purl()), Some(SESSION)).await;
    let next = first["next"]["href"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let rest = Install {
        pool,
        held,
        readable,
    };
    let (_, second) = rest.get(&next, Some(SESSION)).await;

    assert_eq!(
        (artefacts_listed(&first), artefacts_listed(&second)),
        (Vec::new(), vec![shown])
    );
}

#[tokio::test]
async fn an_anonymous_caller_sees_only_anonymously_readable_holdings() {
    let public = repository(true);
    let private = repository(false);
    let mut install = Install::new()
        .await
        .anonymously_readable(&public)
        .readable(&private);
    let rxjs = npm("7.8.1");
    let published = install.artefact(&rxjs, &paths(1), &[&public]).await;
    install.artefact(&rxjs, &paths(1), &[&private]).await;

    let (status, body) = install.get(&lookup(&rxjs.purl()), None).await;

    assert_eq!(
        (status, artefacts_listed(&body)),
        (StatusCode::OK, vec![published])
    );
}

#[tokio::test]
async fn a_lookup_by_something_that_is_not_a_purl_is_refused_as_such() {
    let install = Install::new().await;

    let (status, body) = install.get(&lookup("rxjs@7.8.1"), Some(SESSION)).await;

    assert_eq!(
        (status, body["type"].clone()),
        (
            StatusCode::BAD_REQUEST,
            json!("urn:vauban:problem:not-a-purl")
        )
    );
}

#[tokio::test]
async fn a_page_cursor_vauban_did_not_mint_is_refused() {
    let install = Install::new().await;
    let uri = format!("{}&after=not-a-cursor", lookup("pkg:npm/rxjs@7.8.1"));

    let (status, body) = install.get(&uri, Some(SESSION)).await;

    assert_eq!(
        (status, body["type"].clone()),
        (
            StatusCode::BAD_REQUEST,
            json!("urn:vauban:problem:not-a-page")
        )
    );
}
