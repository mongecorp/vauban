//! The `.crate` Cargo downloads, as far as policy lets it pass: Cargo prints the body of a refusal
//! as it is, asks four times while it is told to wait, ten seconds at most each time, then gives up.

use axum::body::Bytes;
use axum::body::{Body, to_bytes};
use axum::http::{Request, header};
use tower::ServiceExt;
use vauban_ecosystem::application::port::{
    CargoCrates, CargoIndex, CargoRepositories, CargoRepositoriesUnavailable, CargoRepository,
    CrateFile, CratesUnavailable, FoundCargoRepository,
};
use vauban_ecosystem::contract::CrateName;
use vauban_ecosystem::infrastructure::http::cargo::{Cargo, router};
use vauban_identity_contract::Caller;
use vauban_public_origin::{PublicOrigin, TrustedProxies};

use crate::support::Tokens;

/// The one repository anyone may read.
struct CratesIo;

impl CargoRepositories for CratesIo {
    async fn find(
        &self,
        _: &Caller,
        name: &str,
    ) -> Result<Option<FoundCargoRepository>, CargoRepositoriesUnavailable> {
        let name = name.to_owned();
        Ok((name == "crates-io")
            .then_some(FoundCargoRepository::Readable(CargoRepository { name })))
    }
}

struct NoIndex;

impl CargoIndex for NoIndex {
    async fn index_file(
        &self,
        _: &Caller,
        _: &CargoRepository,
        _: &CrateName,
    ) -> Result<Option<Bytes>, CratesUnavailable> {
        Ok(None)
    }
}

/// Answers any download with what it makes.
struct Answering(fn() -> CrateFile);

impl CargoCrates for Answering {
    async fn crate_file(
        &self,
        _: &Caller,
        _: &CargoRepository,
        _: &str,
        _: &str,
    ) -> Result<CrateFile, CratesUnavailable> {
        Ok((self.0)())
    }
}

/// The status, the wait asked and the body of a download answered so.
async fn downloaded(file: fn() -> CrateFile, public_url: Option<&str>) -> (u16, String, String) {
    let origin = PublicOrigin::new(public_url, TrustedProxies::default());
    let cargo = Cargo::new(Tokens, CratesIo, NoIndex, Answering(file), origin);
    let request = Request::get("/cargo/crates-io/api/v1/crates/rsa/0.9.10/download")
        .body(Body::empty())
        .expect("a request");
    let response = router(cargo)
        .oneshot(request)
        .await
        .expect("the router answers");
    let status = response.status().as_u16();
    let wait = response
        .headers()
        .get(header::RETRY_AFTER)
        .map_or("", |wait| wait.to_str().expect("a readable wait"))
        .to_owned();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (
        status,
        wait,
        String::from_utf8(body.to_vec()).expect("a readable body"),
    )
}

fn refused(explanation: Option<&str>) -> CrateFile {
    CrateFile::Refused {
        rule: "no-critical".to_owned(),
        denial: "dn_0000".to_owned(),
        explanation: explanation.map(str::to_owned),
    }
}

#[tokio::test]
async fn a_refused_crate_names_its_rule_and_the_address_of_its_denial() {
    let answered = downloaded(|| refused(None), Some("https://vauban.example.org")).await;

    assert_eq!(
        answered,
        (
            403,
            String::new(),
            "The download is refused by policy: rule `no-critical`, denial \
             https://vauban.example.org/supply/denials/dn_0000\n"
                .to_owned()
        )
    );
}

#[tokio::test]
async fn a_refused_crate_says_what_policy_explains_and_the_denial_alone_where_no_address_is_known()
{
    let (_, _, said) = downloaded(|| refused(Some("It is unsigned.")), None).await;

    assert_eq!(
        said,
        "The download is refused by policy: rule `no-critical`, denial dn_0000. It is unsigned.\n"
    );
}

#[tokio::test]
async fn a_crate_policy_has_not_decided_is_asked_again_after_the_longest_wait_cargo_keeps() {
    let answered = [
        downloaded(|| CrateFile::BeingEvaluated, None).await,
        downloaded(|| CrateFile::PolicyUnavailable, None).await,
    ];

    assert_eq!(
        answered,
        [
            "The crate is being evaluated by policy; retry shortly\n",
            "Policy cannot be asked right now; retry later\n"
        ]
        .map(|said| (503, "10".to_owned(), said.to_owned()))
    );
}

#[tokio::test]
async fn a_crate_that_could_not_be_evaluated_asks_for_an_operator_and_for_no_wait() {
    let answered = [
        downloaded(|| CrateFile::CompositionGivenUp, None).await,
        downloaded(|| CrateFile::MatchingGivenUp, None).await,
    ];

    assert_eq!(
        answered,
        [
            "reading its composition failed",
            "matching it against the advisories failed"
        ]
        .map(|failed| (
            503,
            String::new(),
            format!(
                "The crate could not be evaluated: {failed}; an operator has to act before it can be downloaded\n"
            )
        ))
    );
}
