//! A remote Cargo repository, read by Cargo and filled from its upstream.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vauban_registry::contract::CARGO_CRATE;

use crate::cargo_protocol::declaring;
use crate::rust_findings::{advisory, maintained, refusing_from_high};
use crate::served_registry::ServedRegistry;

const FIRST: &str = r#"{"name":"left-pad","vers":"1.0.0","deps":[],"cksum":"aa","features":{},"yanked":true,"pubtime":"2026-01-02T03:04:05Z"}
"#;
const PUBLISHED_SINCE: &str = r#"{"name":"left-pad","vers":"1.1.0","deps":[],"cksum":"bb","features":{},"yanked":false,"pubtime":"2026-02-03T04:05:06Z"}
"#;
const LEFT_PAD: &str = "/cargo/crates-io/le/ft/left-pad";
const UNREADABLE: &[u8] = b"no crate at all";
const DOWNLOADS: &str = "/cargo/crates-io/api/v1/crates";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Serving {
    First,
    PublishedSince,
    Failing,
    Limiting,
    /// Takes a request and never answers it.
    Silent,
}

/// `Inflector` 0.11.4 as Cargo packs it, but for the compression: its manifest, and nothing else.
fn inflector_0_11_4() -> Vec<u8> {
    let manifest = b"[package]\nname = \"Inflector\"\nversion = \"0.11.4\"\nlicense = \"MIT\"\n";
    let mut archive = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(manifest.len() as u64);
    header.set_mode(0o644);
    archive
        .append_data(
            &mut header,
            "Inflector-0.11.4/Cargo.toml",
            manifest.as_slice(),
        )
        .expect("a file is archived");
    archive.into_inner().expect("a crate")
}

fn checksum_of(packed: &[u8]) -> String {
    Sha256::digest(packed)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `Inflector` as an index files it: 0.11.3, which packs no manifest, 0.11.4, and 0.11.5 with the
/// checksum of 0.11.4.
fn inflector() -> String {
    [
        ("0.11.3", UNREADABLE.to_vec()),
        ("0.11.4", inflector_0_11_4()),
        ("0.11.5", inflector_0_11_4()),
    ]
    .map(|(version, packed)| {
        let checksum = checksum_of(&packed);
        format!(
            r#"{{"name":"Inflector","vers":"{version}","deps":[],"cksum":"{checksum}","features":{{}},"yanked":false,"pubtime":"2019-03-04T05:06:07Z"}}"#
        ) + "\n"
    })
    .concat()
}

/// What an upstream index serves, and what it was asked: each path, with the entity tag sent.
#[derive(Clone)]
struct Upstream {
    address: String,
    serving: Arc<Mutex<Serving>>,
    /// Where it redirects a download of a crate below `/moved`.
    redirects_to: Arc<Mutex<String>>,
    /// Where it says its crates are.
    crates_at: Arc<Mutex<String>>,
    asked: Arc<Mutex<Vec<(String, String)>>>,
}

impl Upstream {
    async fn listening() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a local port");
        let address = format!("http://{}", listener.local_addr().expect("a bound address"));
        let upstream = Self {
            crates_at: Arc::new(Mutex::new(format!("{address}/crates"))),
            address,
            redirects_to: Arc::default(),
            serving: Arc::new(Mutex::new(Serving::First)),
            asked: Arc::default(),
        };
        let router = Router::new().fallback(answer).with_state(upstream.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        upstream
    }

    fn serves(&self, serving: Serving) {
        *self.serving.lock().expect("the state is not poisoned") = serving;
    }

    fn says_its_crates_are_at(&self, address: String) {
        *self.crates_at.lock().expect("the state is not poisoned") = address;
    }

    fn asked(&self) -> Vec<(String, String)> {
        self.asked
            .lock()
            .expect("the record is not poisoned")
            .clone()
    }

    fn asked_for_crates(&self) -> usize {
        let is_a_crate = |path: &str| path.starts_with("/crates/");
        self.asked()
            .iter()
            .filter(|(path, _)| is_a_crate(path))
            .count()
    }

    async fn mirrored(&self) -> ServedRegistry {
        declaring(&format!(
            "crates-io={};ecosystem=cargo;anonymous-read",
            self.address
        ))
        .await
    }
}

async fn answer(State(upstream): State<Upstream>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let sent = request
        .headers()
        .get(header::IF_NONE_MATCH)
        .map_or("", |tag| tag.to_str().expect("a readable tag"))
        .to_owned();
    upstream
        .asked
        .lock()
        .expect("the record is not poisoned")
        .push((path.clone(), sent.clone()));
    let serving = *upstream.serving.lock().expect("the state is not poisoned");
    let (tag, content) = match serving {
        Serving::First => ("\"first\"", FIRST.to_owned()),
        Serving::PublishedSince => ("\"since\"", format!("{FIRST}{PUBLISHED_SINCE}")),
        Serving::Failing => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        Serving::Limiting => {
            return (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "7")]).into_response();
        }
        Serving::Silent => return std::future::pending().await,
    };
    let crates = upstream
        .crates_at
        .lock()
        .expect("the state is not poisoned")
        .clone();
    match (path.as_str(), sent == tag) {
        ("/config.json", _) => axum::Json(serde_json::json!({ "dl": crates })).into_response(),
        ("/in/fl/inflector", _) => inflector().into_response(),
        ("/crates/Inflector/0.11.3/download", _) => UNREADABLE.into_response(),
        ("/crates/Inflector/0.11.4/download", _) => inflector_0_11_4().into_response(),
        ("/crates/Inflector/0.11.5/download", _) => b"rewritten".into_response(),
        ("/moved/Inflector/0.11.4/download", _) => {
            let private = upstream
                .redirects_to
                .lock()
                .expect("the state is not poisoned")
                .clone();
            Redirect::temporary(&format!("{private}/crates/Inflector/0.11.4/download"))
                .into_response()
        }
        ("/le/ft/left-pad", true) => StatusCode::NOT_MODIFIED.into_response(),
        ("/le/ft/left-pad", false) => ([(header::ETAG, tag)], content).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Makes what `registry` keeps of its upstream's index an hour old.
async fn an_hour_later(registry: &ServedRegistry) {
    registry
        .database
        .as_superuser(
            "UPDATE vauban.upstream_index_file SET asked_at = asked_at - interval '1 hour'",
        )
        .await;
}

fn asked_left_pad(tag: &str) -> (String, String) {
    ("/le/ft/left-pad".to_owned(), tag.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_a_crate_s_index_lines_as_its_upstream_wrote_them_asked_once() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;

    let read = [LEFT_PAD, LEFT_PAD]
        .map(|path| registry.reads_anonymously(path))
        .map(|answer| (answer.status, answer.body));

    assert_eq!(read, [(200, FIRST.to_owned()), (200, FIRST.to_owned())]);
    assert_eq!(upstream.asked(), [asked_left_pad("")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_holds_the_current_index_file_is_sent_nothing_again() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    let held = registry
        .reads_anonymously(LEFT_PAD)
        .header("etag")
        .to_owned();

    let as_a_compressing_proxy_sends_it = format!("W/{held}");
    let answered = [&held, &as_a_compressing_proxy_sends_it]
        .map(|held| registry.reads_sending(&format!("If-None-Match: {held}"), LEFT_PAD))
        .map(|answer| (answer.status, answer.body));

    assert_eq!(answered, [(304, String::new()), (304, String::new())]);
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_not_found_for_a_crate_its_upstream_does_not_know() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;

    let answer = registry.reads_anonymously("/cargo/crates-io/ri/gh/right-pad");

    assert_eq!(answer.status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn asks_its_upstream_for_no_path_that_is_no_crate_s_index_file() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;

    let answered = [
        "le/ft/right-pad",
        "Le/ft/Left-pad",
        "le/ft/..%2fleft-pad",
        "left-pad",
    ]
    .map(|path| {
        registry
            .reads_anonymously(&format!("/cargo/crates-io/{path}"))
            .status
    });

    assert_eq!((answered, upstream.asked()), ([404; 4], Vec::new()));
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_a_version_published_since_once_what_it_kept_is_no_longer_fresh() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    registry.reads_anonymously(LEFT_PAD);
    upstream.serves(Serving::PublishedSince);

    let fresh = registry.reads_anonymously(LEFT_PAD).body;
    an_hour_later(&registry).await;
    let read_again = registry.reads_anonymously(LEFT_PAD).body;

    assert_eq!(
        [fresh, read_again],
        [FIRST.to_owned(), format!("{FIRST}{PUBLISHED_SINCE}")]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn asks_again_only_for_what_changed_and_no_more_while_it_is_fresh() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    registry.reads_anonymously(LEFT_PAD);
    an_hour_later(&registry).await;

    let read = [LEFT_PAD, LEFT_PAD].map(|path| registry.reads_anonymously(path).body);

    assert_eq!(read, [FIRST, FIRST]);
    assert_eq!(
        upstream.asked(),
        [asked_left_pad(""), asked_left_pad("\"first\"")]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_what_it_kept_when_its_upstream_fails_and_asks_it_once() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    registry.reads_anonymously(LEFT_PAD);
    an_hour_later(&registry).await;
    upstream.serves(Serving::Failing);

    let read = [LEFT_PAD, LEFT_PAD].map(|path| registry.reads_anonymously(path).body);

    assert_eq!(
        (read, upstream.asked().len()),
        ([FIRST.to_owned(), FIRST.to_owned()], 2)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_what_it_kept_when_its_upstream_limits_requests() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    registry.reads_anonymously(LEFT_PAD);
    an_hour_later(&registry).await;
    upstream.serves(Serving::Limiting);

    let read = registry.reads_anonymously(LEFT_PAD);

    assert_eq!((read.status, read.body), (200, FIRST.to_owned()));
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_what_it_kept_within_seconds_when_its_upstream_never_answers_then_at_once() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    registry.reads_anonymously(LEFT_PAD);
    an_hour_later(&registry).await;
    upstream.serves(Serving::Silent);

    let [first, second] = [LEFT_PAD, LEFT_PAD].map(|path| {
        let asked_at = Instant::now();
        let body = registry.reads_anonymously(path).body;
        (body, asked_at.elapsed())
    });

    assert_eq!([&first.0, &second.0], [FIRST, FIRST]);
    assert!(first.1 < Duration::from_secs(8), "waited {:?}", first.1);
    assert!(second.1 < Duration::from_secs(1), "waited {:?}", second.1);
}

#[tokio::test(flavor = "multi_thread")]
async fn tells_an_upstream_that_fails_from_one_that_limits_requests_and_for_how_long() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;

    let answered = [Serving::Failing, Serving::Limiting].map(|serving| {
        upstream.serves(serving);
        let answer = registry.reads_anonymously(LEFT_PAD);
        (answer.status, answer.header("retry-after").to_owned())
    });

    assert_eq!(answered, [(502, String::new()), (503, "7".to_owned())]);
}

/// How many versions of `Inflector` the registry holds.
async fn held(registry: &ServedRegistry) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM package_version WHERE package = 'Inflector'")
        .fetch_one(&registry.database.pool().await)
        .await
        .expect("the versions are readable")
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_a_crate_as_its_upstream_does_fetched_once_and_kept() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    let path = format!("{DOWNLOADS}/Inflector/0.11.4/download");

    let downloaded = [&path, &path]
        .map(|path| registry.reads_anonymously(path))
        .map(|answer| (answer.status, answer.body.into_bytes()));

    assert_eq!(
        downloaded,
        [(200, inflector_0_11_4()), (200, inflector_0_11_4())]
    );
    assert_eq!((upstream.asked_for_crates(), held(&registry).await), (1, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_a_crate_it_holds_without_asking_an_upstream_that_fails_or_never_answers() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    let path = format!("{DOWNLOADS}/Inflector/0.11.4/download");
    registry.reads_anonymously(&path);
    let asked = upstream.asked().len();

    let served = [Serving::Failing, Serving::Silent].map(|serving| {
        upstream.serves(serving);
        let answer = registry.reads_anonymously(&path);
        (answer.status, answer.body.into_bytes())
    });

    assert_eq!(
        served,
        [(200, inflector_0_11_4()), (200, inflector_0_11_4())]
    );
    assert_eq!(upstream.asked().len(), asked);
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_that_its_upstream_fails_for_a_crate_it_does_not_hold() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    registry.reads_anonymously("/cargo/crates-io/in/fl/inflector");
    upstream.serves(Serving::Failing);

    let answer = registry.reads_anonymously(&format!("{DOWNLOADS}/Inflector/0.11.4/download"));

    assert_eq!(answer.status, 502);
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_a_crate_that_does_not_match_the_checksum_its_index_lists_and_keeps_none_of_it() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;

    let answer = registry.reads_anonymously(&format!("{DOWNLOADS}/Inflector/0.11.5/download"));

    assert_eq!((answer.status, held(&registry).await), (502, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn answers_not_found_for_a_version_its_upstream_does_not_list() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;

    let answered = ["Inflector/9.9.9", "right-pad/1.0.0", "Inflector"].map(|asked| {
        registry
            .reads_anonymously(&format!("{DOWNLOADS}/{asked}/download"))
            .status
    });

    assert_eq!((answered, upstream.asked_for_crates()), ([404; 3], 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn follows_no_upstream_to_crates_at_a_private_address_of_another_origin() {
    let private = Upstream::listening().await;
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;
    let path = format!("{DOWNLOADS}/Inflector/0.11.4/download");
    private.address.clone_into(
        &mut upstream
            .redirects_to
            .lock()
            .expect("the state is not poisoned"),
    );

    let answered = [
        format!("{}/crates", private.address),
        format!("{}/moved", upstream.address),
    ]
    .map(|crates| {
        upstream.says_its_crates_are_at(crates);
        registry.reads_anonymously(&path).status
    });

    assert_eq!((answered, private.asked_for_crates()), ([502, 502], 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn cargo_is_told_a_crate_s_length_and_downloads_none_without_a_token_it_needs() {
    let upstream = Upstream::listening().await;
    let registry = declaring(&format!(
        "crates-io={};ecosystem=cargo;read=holder",
        upstream.address
    ))
    .await;
    let path = format!("{DOWNLOADS}/Inflector/0.11.4/download");

    let refused = registry.reads_anonymously(&path).status;
    let served = registry.reads_as_cargo(&path);

    assert_eq!(
        (refused, served.status, served.header("content-length")),
        (401, 200, inflector_0_11_4().len().to_string().as_str())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_a_crate_it_holds_by_its_name_and_version_among_what_the_registry_holds() {
    let upstream = Upstream::listening().await;
    let registry = declaring(&format!(
        "crates-io={};ecosystem=cargo;read=holder",
        upstream.address
    ))
    .await;
    registry.reads_as_cargo(&format!("{DOWNLOADS}/Inflector/0.11.4/download"));

    let listed = registry.reads_signed_in("/api/artefacts").json();

    let listed = &listed["artefacts"][0];
    assert_eq!(
        (&listed["mediaType"], &listed["package"]),
        (
            &CARGO_CRATE.into(),
            &serde_json::json!({ "name": "Inflector", "version": "0.11.4" })
        ),
        "{listed}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dates_a_crate_it_holds_from_its_download_not_from_its_publication() {
    let upstream = Upstream::listening().await;
    let registry = declaring(&format!(
        "crates-io={};ecosystem=cargo;read=holder",
        upstream.address
    ))
    .await;
    let before = OffsetDateTime::now_utc();
    registry.reads_as_cargo(&format!("{DOWNLOADS}/Inflector/0.11.4/download"));

    let listed = registry.reads_signed_in("/api/artefacts").json();
    let digest = listed["artefacts"][0]["digest"].as_str().expect("a digest");
    let page = registry
        .reads_signed_in(&format!("/api/artefacts/{digest}"))
        .json();

    let dates = [
        &listed["artefacts"][0]["pushedAt"],
        &page["placements"][0]["pushedAt"],
    ]
    .map(|date| date.as_str().expect("a date"))
    .map(|date| OffsetDateTime::parse(date, &Rfc3339).expect("a date"));
    assert!(
        dates.iter().all(|date| *date >= before),
        "{dates:?} before {before}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ingests_a_crate_it_pulls_through_as_the_crate_it_is_held_as() {
    let upstream = Upstream::listening().await;
    let registry = upstream.mirrored().await;

    registry.reads_anonymously(&format!("{DOWNLOADS}/Inflector/0.11.4/download"));

    let ingested: serde_json::Value =
        sqlx::query_scalar("SELECT payload FROM outbox WHERE topic = 'artefact.ingested'")
            .fetch_one(&registry.database.pool().await)
            .await
            .expect("the ingestion is announced");
    assert_eq!(
        (&ingested["media_type"], &ingested["held_as"]),
        (
            &CARGO_CRATE.into(),
            &serde_json::json!({
                "ecosystem": "cargo", "namespace": null, "name": "Inflector", "version": "0.11.4"
            })
        )
    );
}

/// The remote enforcing a policy that refuses a finding of high severity, its feed holding one on
/// the versions of `Inflector` below `fixed`.
async fn enforcing_with_a_finding_below(fixed: &str, upstream: &Upstream) -> ServedRegistry {
    let registry = upstream.mirrored().await;
    refusing_from_high(&registry).await;
    let severe = serde_json::json!({ "database_specific": { "severity": "HIGH" } });
    maintained(
        &registry,
        &[advisory("GHSA-9999-9999-9999", "Inflector", fixed, severe)],
    );
    registry
        .database
        .as_superuser("UPDATE vauban.repository SET is_enforcement_enabled = true")
        .await;
    registry
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crate_is_served_or_refused_on_the_advisories_of_its_version_where_policy_is_enforced() {
    let upstream = Upstream::listening().await;
    let path = format!("{DOWNLOADS}/Inflector/0.11.4/download");
    let mut answered = Vec::new();

    for fixed in ["0.11.4", "0.11.5"] {
        let registry = enforcing_with_a_finding_below(fixed, &upstream).await;
        answered.push(registry.reads_anonymously(&path).status);
    }

    assert_eq!(answered, [200, 403]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_crate_tells_cargo_its_rule_and_the_denial_people_look_up() {
    let upstream = Upstream::listening().await;
    let registry = enforcing_with_a_finding_below("0.11.5", &upstream).await;

    let refused = registry.reads_anonymously(&format!("{DOWNLOADS}/Inflector/0.11.4/download"));

    let denial: String = sqlx::query_scalar("SELECT ref FROM denial")
        .fetch_one(&registry.database.pool().await)
        .await
        .expect("the denial is kept");
    assert_eq!(
        refused.body,
        format!("The download is refused by policy: rule `nothing-high`, denial {denial}\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crate_that_cannot_be_read_is_judged_unevaluable_for_want_of_its_composition() {
    let upstream = Upstream::listening().await;
    let registry = declaring(&format!(
        "crates-io={};ecosystem=cargo;read=holder",
        upstream.address
    ))
    .await;
    refusing_from_high(&registry).await;
    let checksum = checksum_of(UNREADABLE);
    let verdicts = format!("/api/artefacts/sha256:{checksum}/verdicts");
    registry.reads_as_cargo(&format!("{DOWNLOADS}/Inflector/0.11.3/download"));

    let asked = Instant::now();
    let mut judged = serde_json::Value::Null;
    while judged["unevaluable"] != "composition-unknown"
        && asked.elapsed() < Duration::from_secs(20)
    {
        judged = registry.reads_signed_in(&verdicts).json()["verdicts"][0].clone();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert_eq!(
        (&judged["verdict"], &judged["unevaluable"]),
        (&"unevaluable".into(), &"composition-unknown".into()),
        "{judged}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_for_good_a_crate_that_would_take_the_repository_past_its_quota() {
    let upstream = Upstream::listening().await;
    let registry = declaring(&format!(
        "crates-io={};ecosystem=cargo;anonymous-read;quota=4",
        upstream.address
    ))
    .await;
    // The store every test shares may hold the crate already, and then tells no size for it.
    let (digest, size) = (checksum_of(&inflector_0_11_4()), inflector_0_11_4().len());
    let sized =
        format!("INSERT INTO vauban.blob (digest, size) VALUES ('sha256:{digest}', {size})");
    registry.database.as_superuser(&sized).await;

    let answer = registry.reads_anonymously(&format!("{DOWNLOADS}/Inflector/0.11.4/download"));

    assert_eq!((answer.status, answer.header("retry-after")), (403, ""));
    assert!(answer.body.contains("quota"), "{}", answer.body);
}
