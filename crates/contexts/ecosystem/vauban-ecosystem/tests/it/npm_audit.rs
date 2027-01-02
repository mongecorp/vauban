//! `npm audit`'s bulk advisories request, answered from the advisories filed against what it names.

use std::io::Write;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use vauban_intel_contract::{AffectedRange, AffectedUpTo, AskedPackage, PackageAdvisory};
use vauban_memory_budget::MemoryBudget;

use crate::support::{
    Advisories, Answer, Answering, Packages, TOKEN, answered_within, audited, declared,
};

const BULK: &str = "/npm/team/js/-/npm/v1/security/advisories/bulk";

fn below(fixed: &str) -> AffectedRange {
    AffectedRange {
        introduced: "0".to_owned(),
        up_to: AffectedUpTo::Fixed(fixed.to_owned()),
    }
}

fn advisory(id: &str, severity: Option<&str>, ranges: Vec<AffectedRange>) -> PackageAdvisory {
    PackageAdvisory {
        id: id.to_owned(),
        title: format!("{id} pads too far"),
        severity: severity.map(str::to_owned),
        url: Some(format!("https://example.test/{id}")),
        ranges,
    }
}

fn filed(package: &str, advisories: Vec<PackageAdvisory>) -> Advisories {
    Advisories {
        filed: [(package.to_owned(), advisories)].into(),
        ..Advisories::default()
    }
}

fn gzipped(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).expect("the body compresses");
    encoder.finish().expect("the body compresses")
}

/// The bulk request npm sends, gzipped as npm sends it.
fn bulk(body: &[u8]) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(BULK)
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .body(Body::from(gzipped(body)))
        .expect("a request")
}

async fn audit(advisories: Advisories, asked: Value) -> Answer {
    let request = bulk(asked.to_string().as_bytes());
    audited(
        declared(),
        Packages::answering(Answering::Kept),
        advisories,
        request,
    )
    .await
}

#[tokio::test]
async fn answers_a_package_with_each_advisory_filed_against_it_as_npm_reads_them() {
    let advisories = filed(
        "left-pad",
        vec![advisory("GHSA-pad", Some("MODERATE"), vec![below("1.3.0")])],
    );

    let answer = audit(advisories, json!({ "left-pad": ["1.2.0"] })).await;

    assert_eq!(
        (answer.status, answer.body),
        (
            StatusCode::OK,
            json!({ "left-pad": [{
                "id": "GHSA-pad",
                "url": "https://example.test/GHSA-pad",
                "title": "GHSA-pad pads too far",
                "severity": "moderate",
                "vulnerable_versions": "<1.3.0",
            }]})
        )
    );
}

#[tokio::test]
async fn asks_for_each_package_named_with_every_version_npm_sends() {
    let advisories = Advisories::default();

    audit(
        advisories.clone(),
        json!({ "left-pad": ["1.2.0", "1.3.0"], "@scope/right-pad": ["2.0.0"] }),
    )
    .await;

    assert_eq!(
        advisories.asked.lock().unwrap().clone(),
        vec![vec![
            AskedPackage {
                name: "@scope/right-pad".to_owned(),
                versions: vec!["2.0.0".to_owned()],
            },
            AskedPackage {
                name: "left-pad".to_owned(),
                versions: vec!["1.2.0".to_owned(), "1.3.0".to_owned()],
            },
        ]]
    );
}

#[tokio::test]
async fn answers_nothing_of_a_package_no_advisory_affects() {
    let answer = audit(Advisories::default(), json!({ "left-pad": ["1.2.0"] })).await;

    assert_eq!((answer.status, answer.body), (StatusCode::OK, json!({})));
}

#[tokio::test]
async fn states_high_for_an_advisory_its_source_does_not_rate_and_says_so_after_its_title() {
    let advisories = filed(
        "left-pad",
        vec![advisory("GHSA-pad", None, vec![below("1.3.0")])],
    );

    let answer = audit(advisories, json!({ "left-pad": ["1.2.0"] })).await;

    assert_eq!(
        answer.body["left-pad"][0],
        json!({
            "id": "GHSA-pad",
            "url": "https://example.test/GHSA-pad",
            "title": "GHSA-pad pads too far (no severity stated by its source)",
            "severity": "high",
            "vulnerable_versions": "<1.3.0",
        })
    );
}

#[tokio::test]
async fn states_high_for_a_severity_npm_does_not_rank_and_names_it_after_its_title() {
    let advisories = filed(
        "left-pad",
        vec![advisory(
            "GHSA-pad",
            Some("IMPORTANT"),
            vec![below("1.3.0")],
        )],
    );

    let answer = audit(advisories, json!({ "left-pad": ["1.2.0"] })).await;

    assert_eq!(
        (
            answer.body["left-pad"][0]["title"].clone(),
            answer.body["left-pad"][0]["severity"].clone()
        ),
        (
            json!(
                "GHSA-pad pads too far (its source states IMPORTANT, a severity npm does not rank)"
            ),
            json!("high")
        )
    );
}

#[tokio::test]
async fn keeps_the_title_of_an_advisory_its_source_rates() {
    let advisories = filed(
        "left-pad",
        vec![advisory("GHSA-pad", Some("LOW"), vec![below("1.3.0")])],
    );

    let answer = audit(advisories, json!({ "left-pad": ["1.2.0"] })).await;

    assert_eq!(answer.body["left-pad"][0]["title"], "GHSA-pad pads too far");
}

#[tokio::test]
async fn ranks_a_medium_severity_moderate_as_npm_does() {
    let advisories = filed(
        "left-pad",
        vec![advisory("GHSA-pad", Some("MEDIUM"), vec![below("1.3.0")])],
    );

    let answer = audit(advisories, json!({ "left-pad": ["1.2.0"] })).await;

    assert_eq!(answer.body["left-pad"][0]["severity"], "moderate");
}

#[tokio::test]
async fn leaves_out_an_advisory_whose_range_npm_cannot_read() {
    let advisories = filed(
        "left-pad",
        vec![
            advisory(
                "GHSA-unreadable",
                Some("HIGH"),
                vec![below("not a version")],
            ),
            advisory("GHSA-pad", Some("HIGH"), vec![below("1.3.0")]),
        ],
    );

    let answer = audit(advisories, json!({ "left-pad": ["1.2.0"] })).await;

    assert_eq!(answer.body["left-pad"][0]["id"], "GHSA-pad");
    assert_eq!(answer.body["left-pad"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn reads_an_audit_sent_uncompressed() {
    let advisories = filed(
        "left-pad",
        vec![advisory("GHSA-pad", None, vec![below("1.3.0")])],
    );
    let request = Request::builder()
        .method("POST")
        .uri(BULK)
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from(json!({ "left-pad": ["1.2.0"] }).to_string()))
        .expect("a request");

    let answer = audited(
        declared(),
        Packages::answering(Answering::Kept),
        advisories,
        request,
    )
    .await;

    assert_eq!(answer.body["left-pad"][0]["id"], "GHSA-pad");
}

#[tokio::test]
async fn refuses_an_audit_over_four_mebibytes_once_inflated() {
    let versions = vec!["1.0.0"; 1];
    let padding = " ".repeat(4 * 1024 * 1024);
    let body = format!("{{\"left-pad\":{}{padding}}}", json!(versions));
    let request = bulk(body.as_bytes());

    let answer = audited(
        declared(),
        Packages::answering(Answering::Kept),
        Advisories::default(),
        request,
    )
    .await;

    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn refuses_an_audit_naming_over_ten_thousand_versions() {
    let versions: Vec<String> = (0..=10_000).map(|patch| format!("1.0.{patch}")).collect();

    let answer = audit(Advisories::default(), json!({ "left-pad": versions })).await;

    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn refuses_an_audit_that_is_not_names_and_their_versions() {
    let answer = audit(Advisories::default(), json!({ "left-pad": "1.2.0" })).await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn answers_unavailable_while_the_advisories_cannot_be_read() {
    let advisories = Advisories {
        is_unavailable: true,
        ..Advisories::default()
    };

    let answer = audit(advisories, json!({ "left-pad": ["1.2.0"] })).await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn asks_a_token_of_an_anonymous_audit() {
    let request = Request::builder()
        .method("POST")
        .uri(BULK)
        .body(Body::from(gzipped(
            json!({ "left-pad": ["1.2.0"] }).to_string().as_bytes(),
        )))
        .expect("a request");

    let answer = audited(
        declared(),
        Packages::answering(Answering::Kept),
        Advisories::default(),
        request,
    )
    .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(start_paused = true)]
async fn refuses_for_now_an_audit_that_finds_no_memory_left() {
    let memory = MemoryBudget::of(1024);
    let _held = memory.share(1024).await.expect("the budget is free");
    let request = Request::post(BULK)
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from(json!({ "left-pad": ["1.0.0"] }).to_string()))
        .expect("a request");

    let answer = answered_within(memory, Packages::answering(Answering::Kept), request).await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}
