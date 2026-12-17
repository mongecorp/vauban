//! The npm registry protocol, spoken over HTTP.

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;
use vauban_ecosystem::application::port::{
    NpmRepositories, NpmRepositoriesUnavailable, NpmRepository,
};
use vauban_ecosystem::infrastructure::http::npm::{Npm, router};
use vauban_identity_contract::{Caller, Identity, IdentityError, PrincipalId};

const TOKEN: &str = "a-reader-s-token";

/// One token, naming a reader.
struct Tokens;

impl Identity for Tokens {
    async fn resolve(&self, bearer: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((bearer == TOKEN)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(uuid::Uuid::from_u128(1)))))
    }
}

/// The npm repositories each caller may read: `anonymous` by anyone, `readers` by a token only.
struct Declared {
    anonymous: &'static [&'static str],
    readers: &'static [&'static str],
}

impl NpmRepositories for Declared {
    async fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<Option<NpmRepository>, NpmRepositoriesUnavailable> {
        let is_readable = self.anonymous.contains(&name)
            || (caller.principal() != PrincipalId::ANONYMOUS && self.readers.contains(&name));
        Ok(is_readable.then(|| NpmRepository {
            name: name.to_owned(),
        }))
    }
}

/// Repositories that cannot be read.
struct Unreachable;

impl NpmRepositories for Unreachable {
    async fn find(
        &self,
        _: &Caller,
        _: &str,
    ) -> Result<Option<NpmRepository>, NpmRepositoriesUnavailable> {
        Err(NpmRepositoriesUnavailable("the database is down".into()))
    }
}

struct Answer {
    status: StatusCode,
    authenticate: Option<String>,
    body: Value,
}

async fn get(path: &str, token: Option<&str>) -> Answer {
    let declared = Declared {
        anonymous: &["open/js"],
        readers: &["team/js"],
    };
    answer(router(Npm::new(Tokens, declared)), path, token).await
}

async fn answer(router: axum::Router, path: &str, token: Option<&str>) -> Answer {
    let mut request = Request::get(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = router
        .oneshot(request.body(Body::empty()).expect("a request"))
        .await
        .expect("the router answers");
    let status = response.status();
    let authenticate = response
        .headers()
        .get("www-authenticate")
        .map(|value| value.to_str().expect("a header").to_owned());
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    Answer {
        status,
        authenticate,
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    }
}

#[tokio::test]
async fn an_npm_repository_answers_a_ping() {
    let answer = get("/npm/open/js/-/ping", None).await;

    assert_eq!((answer.status, answer.body), (StatusCode::OK, json!({})));
}

#[tokio::test]
async fn an_npm_repository_answers_a_ping_to_a_token_that_may_read_it() {
    let answer = get("/npm/team/js/-/ping", Some(TOKEN)).await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn a_repository_nobody_declared_is_not_found() {
    let answer = get("/npm/other/js/-/ping", Some(TOKEN)).await;

    assert_eq!(
        (answer.status, answer.body),
        (StatusCode::NOT_FOUND, json!({ "error": "Not found" }))
    );
}

#[tokio::test]
async fn what_the_protocol_does_not_answer_yet_is_not_found() {
    let answer = get("/npm/open/js/left-pad", None).await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_anonymous_client_is_asked_to_authenticate_for_a_repository_it_may_not_read() {
    let answer = get("/npm/team/js/-/ping", None).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer.authenticate.as_deref(), Some("Bearer"));
    assert_eq!(answer.body, json!({ "error": "Unauthorized" }));
}

#[tokio::test]
async fn a_token_that_names_nobody_is_refused() {
    let answer = get("/npm/open/js/-/ping", Some("a-revoked-token")).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_protocol_is_unavailable_while_the_repositories_are() {
    let answer = answer(
        router(Npm::new(Tokens, Unreachable)),
        "/npm/open/js/-/ping",
        None,
    )
    .await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}
