//! `/api/advisories`: every advisory kept, a page at a time, for whoever is signed in.

use std::collections::HashSet;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_intel::application::port::{
    AdvisoryReference, FeedsAccessError, FeedsNoLongerSynced, FindingsAccess, KnownAdvisories,
    KnownAdvisory, KnownCursor, KnownFilter, RegisterScope,
};
use vauban_intel::contract::{
    AdvisorySetUnavailable, BaseScore, CurrentAdvisorySet, FindingsUnavailable, Scoring,
};
use vauban_intel::infrastructure::http::{KnownAdvisoriesApi, known_advisories_router};
use vauban_registry::contract::{ReadableAuthorities, ReadableAuthoritiesUnavailable};

const SESSION: &str = "vauban_session=a-live-session";
const READABLE: Uuid = Uuid::from_u128(1);

fn known(id: &str) -> KnownAdvisory {
    KnownAdvisory {
        advisory: AdvisoryReference {
            feed: "npm".to_owned(),
            id: id.to_owned(),
        },
        cve: Some("CVE-2026-1234".to_owned()),
        summary: Some("A flaw.".to_owned()),
        severity: Some("HIGH".to_owned()),
        scoring: Scoring::Stated(BaseScore::new(7.5).expect("a base score")),
        modified: datetime!(2026-12-09 08:15 UTC),
        is_withdrawn: false,
        is_no_longer_listed: false,
        affected: 0,
    }
}

/// The advisories kept, in the order they are read; each reaches three holdings across the install
/// and one among those the caller may read.
struct Kept(Vec<KnownAdvisory>);

fn is_passing(known: &KnownAdvisory, filter: &KnownFilter) -> bool {
    filter
        .named
        .as_ref()
        .is_none_or(|name| *name == known.advisory.id)
        && filter
            .feed
            .as_ref()
            .is_none_or(|feed| *feed == known.advisory.feed)
}

impl KnownAdvisories for Kept {
    async fn page(
        &self,
        scope: &RegisterScope,
        filter: &KnownFilter,
        after: Option<&KnownCursor>,
        limit: usize,
    ) -> Result<Vec<KnownAdvisory>, FindingsUnavailable> {
        let affected = match scope {
            RegisterScope::Install => 3,
            RegisterScope::Authorities(readable) => {
                assert_eq!(readable, &[READABLE]);
                1
            }
        };
        Ok(self
            .0
            .iter()
            .filter(|known| is_passing(known, filter))
            .filter(|known| after.is_none_or(|after| known.advisory.id > after.advisory.id))
            .take(limit)
            .map(|known| KnownAdvisory {
                affected,
                ..known.clone()
            })
            .collect())
    }

    async fn total(&self, filter: &KnownFilter) -> Result<u64, FindingsUnavailable> {
        Ok(self
            .0
            .iter()
            .filter(|known| is_passing(known, filter))
            .count() as u64)
    }

    async fn feeds(&self) -> Result<Vec<String>, FindingsUnavailable> {
        Ok(vec!["Debian".to_owned(), "npm".to_owned()])
    }
}

struct Administering(bool);

impl FindingsAccess for Administering {
    async fn may_read(&self, _: &Caller) -> Result<bool, FeedsAccessError> {
        Ok(self.0)
    }
}

struct Readable;

impl ReadableAuthorities for Readable {
    async fn readable(&self, _: &Caller) -> Result<Vec<Uuid>, ReadableAuthoritiesUnavailable> {
        Ok(vec![READABLE])
    }
}

/// Advisory set 12, its feeds last refreshed at 11:46.
struct Sets;

impl CurrentAdvisorySet for Sets {
    async fn version(&self) -> Result<i64, AdvisorySetUnavailable> {
        Ok(12)
    }

    async fn refreshed_at(&self) -> Result<Option<OffsetDateTime>, AdvisorySetUnavailable> {
        Ok(Some(datetime!(2026-12-10 11:46 UTC)))
    }
}

struct NoLongerSynced(&'static str);

impl FeedsNoLongerSynced for NoLongerSynced {
    async fn no_longer_synced(&self) -> Result<HashSet<String>, FindingsUnavailable> {
        Ok(HashSet::from([self.0.to_owned()]))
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
    kept: Vec<KnownAdvisory>,
    is_administering: bool,
    uri: &str,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    let router = known_advisories_router(KnownAdvisoriesApi::new(
        Administering(is_administering),
        Readable,
        Kept(kept),
        Sets,
        NoLongerSynced("Alpine"),
        Session,
    ));
    let mut request = Request::get(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = router
        .oneshot(request.body(Body::empty()).expect("a request"))
        .await
        .expect("a response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn read(kept: Vec<KnownAdvisory>, uri: &str) -> Value {
    let (status, body) = get(kept, true, uri, Some(SESSION)).await;
    assert_eq!(status, StatusCode::OK);
    body
}

fn numbered(count: usize) -> Vec<KnownAdvisory> {
    (0..count).map(|n| known(&format!("GHSA-{n:04}"))).collect()
}

#[tokio::test]
async fn answers_each_advisory_kept_with_what_its_feed_states_and_the_holdings_it_reaches() {
    let body = read(vec![known("GHSA-7fh5-64p2-3v2j")], "/api/advisories").await;

    assert_eq!(
        body,
        json!({
            "advisorySet": 12,
            "refreshedAt": "2026-12-10T11:46:00Z",
            "feeds": ["Debian", "npm"],
            "total": { "method": "GET", "href": "/api/advisories/total" },
            "advisories": [{
                "advisory": "GHSA-7fh5-64p2-3v2j",
                "feed": "npm",
                "isFeedSynced": true,
                "cve": "CVE-2026-1234",
                "summary": "A flaw.",
                "severity": "HIGH",
                "score": 7.5,
                "isScoreStated": true,
                "modifiedAt": "2026-12-09T08:15:00Z",
                "isWithdrawn": false,
                "isNoLongerListed": false,
                "affectedHoldings": 3,
                "links": {
                    "affected": {
                        "method": "GET",
                        "href": "/api/advisories/GHSA-7fh5-64p2-3v2j/affected",
                    },
                },
            }],
        })
    );
}

#[tokio::test]
async fn names_no_cve_apart_where_the_id_says_it() {
    let body = read(vec![known("DEBIAN-CVE-2026-1234")], "/api/advisories").await;

    assert_eq!(body["advisories"][0].get("cve"), None);
}

#[tokio::test]
async fn counts_only_the_holdings_someone_who_does_not_administer_may_read() {
    let (_, body) = get(numbered(1), false, "/api/advisories", Some(SESSION)).await;

    assert_eq!(body["advisories"][0]["affectedHoldings"], 1);
}

#[tokio::test]
async fn says_a_feed_is_no_longer_synced() {
    let mut of_alpine = known("ALPINE-1");
    of_alpine.advisory.feed = "Alpine".to_owned();

    let body = read(vec![of_alpine], "/api/advisories").await;

    assert_eq!(body["advisories"][0]["isFeedSynced"], false);
}

#[tokio::test]
async fn leads_from_a_full_page_to_the_rest_through_the_same_filters() {
    let first = read(numbered(51), "/api/advisories?feed=npm").await;
    let next = first["next"]["href"].as_str().expect("a next page");
    let second = read(numbered(51), next).await;

    assert!(
        next.starts_with("/api/advisories?feed=npm&after="),
        "{next}"
    );
    assert_eq!(first["advisories"].as_array().map(Vec::len), Some(50));
    assert_eq!(second["advisories"][0]["advisory"], "GHSA-0050");
    assert_eq!(second.get("next"), None);
}

#[tokio::test]
async fn offers_no_next_page_after_a_page_exactly_full() {
    let body = read(numbered(50), "/api/advisories").await;

    assert_eq!(body.get("next"), None);
}

#[tokio::test]
async fn reads_a_name_without_the_spaces_around_it_and_none_when_it_is_blank() {
    let one = read(numbered(3), "/api/advisories?named=%20GHSA-0001%20").await;
    let every = read(numbered(3), "/api/advisories?named=%20&feed=").await;

    assert_eq!(one["advisories"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        one["total"]["href"],
        "/api/advisories/total?named=GHSA-0001"
    );
    assert_eq!(every["advisories"].as_array().map(Vec::len), Some(3));
}

#[tokio::test]
async fn counts_the_advisories_across_every_page_through_the_same_filters() {
    let every = read(numbered(51), "/api/advisories/total").await;
    let one = read(numbered(51), "/api/advisories/total?named=GHSA-0001").await;

    assert_eq!(
        (every, one),
        (json!({"advisories": 51}), json!({"advisories": 1}))
    );
}

#[tokio::test]
async fn refuses_a_page_it_did_not_offer() {
    let (status, body) = get(
        vec![],
        true,
        "/api/advisories?after=nonsense",
        Some(SESSION),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["type"], "urn:vauban:problem:page-unknown");
}

#[tokio::test]
async fn asks_a_signed_out_visitor_to_sign_in() {
    for uri in ["/api/advisories", "/api/advisories/total"] {
        let (status, _) = get(vec![], true, uri, None).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
    }
}
