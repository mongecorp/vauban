//! The web session: `/api/session`, an opaque cookie over a server-side row (SAD §4.6.4).

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_identity::application::bootstrap_principal;
use vauban_identity::domain::{Password, SessionLifetime};
use vauban_identity::infrastructure::http::{self, SessionApi};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{PostgresPrincipals, PostgresSessions};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const PASSWORD: &str = "correct horse battery staple";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

struct Install {
    app: Router,
    pool: PgPool,
}

async fn install() -> Install {
    let pool = pool().await;
    let api = SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Argon2Passwords,
        SessionLifetime::default(),
    );
    Install {
        app: http::router(api),
        pool,
    }
}

/// A principal of its own per test, so tests sharing the database never meet.
async fn principal(install: &Install) -> String {
    let name = format!("alex-{}", uuid::Uuid::now_v7().simple());
    bootstrap_principal(
        &PostgresPrincipals::new(install.pool.clone()),
        &Argon2Passwords,
        &name.parse().unwrap(),
        &Password::new(PASSWORD.to_owned()),
    )
    .await
    .unwrap();
    name
}

struct Answer {
    status: StatusCode,
    set_cookie: Option<String>,
    body: Value,
    text: String,
}

async fn send(install: &Install, request: Request<Body>) -> Answer {
    let response = install.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Answer {
        status,
        set_cookie,
        body,
        text,
    }
}

fn sign_in_request(name: &str, password: &str) -> Request<Body> {
    Request::post("/api/session")
        .header(header::CONTENT_TYPE, "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(
            json!({ "name": name, "password": password }).to_string(),
        ))
        .unwrap()
}

async fn sign_in(install: &Install, name: &str) -> (String, Answer) {
    let answer = send(install, sign_in_request(name, PASSWORD)).await;
    let cookie = answer
        .set_cookie
        .as_deref()
        .expect("a session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    (cookie, answer)
}

fn read_request(cookie: &str) -> Request<Body> {
    Request::get("/api/session")
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap()
}

fn sign_out_request(cookie: &str, fetch_site: Option<&str>, origin: Option<&str>) -> Request<Body> {
    let mut request = Request::delete("/api/session")
        .header(header::HOST, "vauban.example")
        .header(header::COOKIE, cookie);
    if let Some(site) = fetch_site {
        request = request.header("sec-fetch-site", site);
    }
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    request.body(Body::empty()).unwrap()
}

async fn age_session(install: &Install, cookie: &str, idle: &str, age: &str) {
    let principal = send(install, read_request(cookie)).await.body["principal"]["id"]
        .as_str()
        .unwrap()
        .parse::<uuid::Uuid>()
        .unwrap();
    sqlx::query(
        "UPDATE session SET last_seen_at = now() - $2::interval, created_at = now() - $3::interval
         WHERE principal_id = $1",
    )
    .bind(principal)
    .bind(idle)
    .bind(age)
    .execute(&install.pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn signing_in_answers_the_principal_and_how_to_sign_out() {
    let install = install().await;
    let name = principal(&install).await;

    let (_, answer) = sign_in(&install, &name).await;

    assert_eq!(answer.status, StatusCode::CREATED);
    assert_eq!(answer.body["principal"]["name"], name.as_str());
    assert_eq!(
        answer.body["affordances"]["signOut"],
        json!({ "method": "DELETE", "href": "/api/session" })
    );
}

#[tokio::test]
async fn the_session_cookie_is_secure_http_only_lax_and_scoped_to_the_api() {
    let install = install().await;
    let name = principal(&install).await;

    let (_, answer) = sign_in(&install, &name).await;

    let cookie = answer.set_cookie.unwrap();
    for attribute in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/api"] {
        assert!(
            cookie.split("; ").any(|part| part == attribute),
            "{attribute} missing from {cookie}"
        );
    }
}

#[tokio::test]
async fn the_session_reads_back_with_its_cookie() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;

    let answer = send(&install, read_request(&cookie)).await;

    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["principal"]["name"], name.as_str());
}

#[tokio::test]
async fn without_a_session_the_session_is_unauthorised() {
    let install = install().await;

    let answer = send(
        &install,
        Request::get("/api/session").body(Body::empty()).unwrap(),
    )
    .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refuses_a_wrong_password_and_an_unknown_principal_alike() {
    let install = install().await;
    let name = principal(&install).await;

    let wrong_password = send(&install, sign_in_request(&name, "not the password")).await;
    let unknown = send(&install, sign_in_request("nobody-at-all", PASSWORD)).await;

    assert_eq!(wrong_password.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_password.set_cookie, None);
    assert_eq!(
        (unknown.status, unknown.text),
        (wrong_password.status, wrong_password.text)
    );
}

#[tokio::test]
async fn a_refused_sign_in_never_repeats_the_credentials() {
    let install = install().await;
    let name = principal(&install).await;

    let answer = send(&install, sign_in_request(&name, "hunter2-secret")).await;

    assert!(!answer.text.contains("hunter2-secret"), "{}", answer.text);
}

#[tokio::test]
async fn signing_out_ends_the_session() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;

    let signed_out = send(
        &install,
        sign_out_request(&cookie, Some("same-origin"), None),
    )
    .await;
    let read = send(&install, read_request(&cookie)).await;

    assert_eq!(signed_out.status, StatusCode::NO_CONTENT);
    assert!(signed_out.set_cookie.unwrap().contains("Max-Age=0"));
    assert_eq!(read.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_row_holds_a_hash_of_the_cookie_never_the_cookie() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;
    let secret = cookie.split_once('=').unwrap().1;

    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM session
         WHERE identifier_hash = convert_to($1, 'UTF8')
            OR encode(identifier_hash, 'hex') = $1
            OR rtrim(translate(encode(identifier_hash, 'base64'), '+/', '-_'), '=') = $1",
    )
    .bind(secret)
    .fetch_one(&install.pool)
    .await
    .unwrap();

    assert_eq!(held, 0);
}

#[tokio::test]
async fn a_session_idle_past_its_limit_has_ended() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;
    age_session(&install, &cookie, "9 hours", "9 hours").await;

    let answer = send(&install, read_request(&cookie)).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_session_in_use_ends_at_its_absolute_limit() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;
    age_session(&install, &cookie, "1 minute", "8 days").await;

    let answer = send(&install, read_request(&cookie)).await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn using_a_session_restarts_its_idle_limit() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;
    age_session(&install, &cookie, "7 hours", "7 hours").await;

    send(&install, read_request(&cookie)).await;

    let last_seen_now: bool = sqlx::query_scalar(
        "SELECT last_seen_at > now() - interval '1 minute' FROM session
         WHERE principal_id = (SELECT id FROM principal WHERE name = $1)",
    )
    .bind(&name)
    .fetch_one(&install.pool)
    .await
    .unwrap();
    assert!(last_seen_now);
}

#[tokio::test]
async fn refuses_a_sign_out_sent_from_another_site() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;

    let answer = send(
        &install,
        sign_out_request(&cookie, Some("cross-site"), None),
    )
    .await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(
        send(&install, read_request(&cookie)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn refuses_a_sign_out_sent_from_a_sibling_host_of_the_same_site() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;

    let answer = send(&install, sign_out_request(&cookie, Some("same-site"), None)).await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn without_fetch_metadata_accepts_an_unsafe_request_from_the_install_s_own_origin() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;

    let answer = send(
        &install,
        sign_out_request(&cookie, None, Some("https://vauban.example")),
    )
    .await;

    assert_eq!(answer.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn without_fetch_metadata_refuses_an_unsafe_request_from_another_origin() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;

    let answer = send(
        &install,
        sign_out_request(&cookie, None, Some("https://tools.example")),
    )
    .await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn refuses_an_unsafe_request_that_says_nothing_of_where_it_came_from() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;

    let answer = send(&install, sign_out_request(&cookie, None, None)).await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_operator_s_principal_is_created_once_and_never_overwritten() {
    let install = install().await;
    let name = principal(&install).await;

    let created_again = bootstrap_principal(
        &PostgresPrincipals::new(install.pool.clone()),
        &Argon2Passwords,
        &name.parse().unwrap(),
        &Password::new("a password set later".to_owned()),
    )
    .await
    .unwrap();

    assert!(!created_again);
    assert_eq!(
        send(&install, sign_in_request(&name, PASSWORD))
            .await
            .status,
        StatusCode::CREATED
    );
}
