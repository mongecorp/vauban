//! The web session: `/api/session`, an opaque cookie over a server-side row (SAD §4.6.4).

use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_identity::application::{
    bootstrap_principal, close_ended_sessions, forget_quiet_attempts,
};
use vauban_identity::domain::{Password, SessionLifetime};
use vauban_identity::infrastructure::http::{self, SessionApi, SessionCaller, TrustedProxies};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresPrincipals, PostgresSessions, PostgresSignInThrottle,
};
use vauban_identity_contract::{Caller, PrincipalId, Sessions};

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
    /// A client address of its own, so tests sharing the throttle never meet.
    client: SocketAddr,
}

async fn install() -> Install {
    let pool = pool().await;
    let api = SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        SessionLifetime::default(),
        TrustedProxies::default(),
    );
    Install {
        app: crate::as_assembled(http::router(api)),
        pool,
        client: a_client_of_its_own(),
    }
}

/// A unique local IPv6 /64, which the throttle counts as one client.
fn a_client_of_its_own() -> SocketAddr {
    let [.., a, b, c, d] = uuid::Uuid::now_v7().as_u128().to_be_bytes();
    let network = std::net::Ipv6Addr::new(
        0xfd00,
        u16::from_be_bytes([a, b]),
        u16::from_be_bytes([c, d]),
        0,
        0,
        0,
        0,
        1,
    );
    SocketAddr::new(network.into(), 40000)
}

/// A principal of its own per test, so tests sharing the database never meet.
async fn principal(install: &Install) -> String {
    let name = format!("alex-{}", uuid::Uuid::now_v7().simple());
    bootstrap_principal(
        &PostgresPrincipals::new(install.pool.clone()),
        &Argon2Passwords::new(1),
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
    retry_after: Option<String>,
    body: Value,
    text: String,
}

async fn send(install: &Install, mut request: Request<Body>) -> Answer {
    request.extensions_mut().insert(ConnectInfo(install.client));
    let response = install.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .map(|value| value.to_str().unwrap().to_owned());
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Answer {
        status,
        set_cookie,
        retry_after,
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
async fn the_session_leads_to_the_principal_s_second_factors() {
    let install = install().await;
    let name = principal(&install).await;

    let (cookie, _) = sign_in(&install, &name).await;
    let answer = send(&install, read_request(&cookie)).await;

    assert_eq!(
        answer.body["affordances"]["secondFactors"],
        json!({ "method": "GET", "href": "/api/second-factors" })
    );
}

#[tokio::test]
async fn the_session_leads_to_the_principal_s_tokens() {
    let install = install().await;
    let name = principal(&install).await;

    let (cookie, _) = sign_in(&install, &name).await;
    let answer = send(&install, read_request(&cookie)).await;

    assert_eq!(
        answer.body["affordances"]["tokens"],
        json!({ "method": "GET", "href": "/api/tokens" })
    );
}

#[tokio::test]
async fn the_session_cookie_is_host_only_secure_http_only_and_lax() {
    let install = install().await;
    let name = principal(&install).await;

    let (_, answer) = sign_in(&install, &name).await;

    let cookie = answer.set_cookie.unwrap();
    assert!(cookie.starts_with("__Host-"), "{cookie}");
    assert!(!cookie.contains("Domain"), "{cookie}");
    for attribute in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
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
    let nobody = format!("nobody-{}", uuid::Uuid::now_v7().simple());
    let unknown = send(&install, sign_in_request(&nobody, PASSWORD)).await;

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
        &Argon2Passwords::new(1),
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

#[tokio::test]
async fn after_five_attempts_a_name_waits_and_is_told_how_long() {
    let install = install().await;
    let name = principal(&install).await;
    for _ in 0..5 {
        send(&install, sign_in_request(&name, "wrong")).await;
    }

    let answer = send(&install, sign_in_request(&name, PASSWORD)).await;

    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(answer.retry_after.as_deref(), Some("30"));
}

#[tokio::test]
async fn guesses_sent_all_at_once_get_no_more_tries_than_guesses_sent_one_by_one() {
    let install = install().await;
    let name = principal(&install).await;

    let guesses = (0..12).map(|_| send(&install, sign_in_request(&name, "wrong")));
    let answers = futures_util::future::join_all(guesses).await;

    let checked = answers
        .iter()
        .filter(|answer| answer.status == StatusCode::UNAUTHORIZED)
        .count();
    assert!((1..=5).contains(&checked), "{checked} guesses were checked");
}

#[tokio::test]
async fn a_sign_in_waiting_on_its_name_signs_in_when_another_sign_in_of_it_succeeds_meanwhile() {
    let install = install().await;
    let name = principal(&install).await;
    send(&install, sign_in_request(&name, "wrong")).await;
    let meanwhile = hold_the_attempts_of(&install.pool, &name).await;

    let (answer, ()) = tokio::join!(
        send(&install, sign_in_request(&name, PASSWORD)),
        forgive_once_waited_on(&install.pool, meanwhile, &name),
    );

    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
}

/// A transaction holding the name's throttle row, as a concurrent sign-in of it does.
async fn hold_the_attempts_of(
    pool: &PgPool,
    name: &str,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let key = vauban_identity::domain::ThrottleKey::for_name(name).0;
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM sign_in_throttle WHERE key = $1 FOR UPDATE")
        .bind(&key[..])
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

/// Forgives the name, as a sign-in of it that succeeds does, once another attempt waits on it.
async fn forgive_once_waited_on(
    pool: &PgPool,
    mut transaction: sqlx::Transaction<'static, sqlx::Postgres>,
    name: &str,
) {
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    let waiting = "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))";
    while sqlx::query_scalar::<_, i64>(waiting)
        .bind(holder)
        .fetch_one(pool)
        .await
        .unwrap()
        == 0
    {
        tokio::task::yield_now().await;
    }
    let key = vauban_identity::domain::ThrottleKey::for_name(name).0;
    sqlx::query("DELETE FROM sign_in_throttle WHERE key = $1")
        .bind(&key[..])
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
}

#[tokio::test]
async fn a_sign_in_waiting_on_its_client_behind_a_later_attempt_is_not_told_to_wait() {
    let install = install().await;
    let name = principal(&install).await;
    send(&install, sign_in_request(&name, "wrong")).await;
    let meanwhile = hold_the_attempts_of_the_client(&install).await;

    let (answer, ()) = tokio::join!(
        send(&install, sign_in_request(&name, PASSWORD)),
        attempt_later_once_waited_on(&install, meanwhile),
    );

    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
}

fn client_key(install: &Install) -> [u8; 32] {
    vauban_identity::domain::ThrottleKey::for_address(install.client.ip()).0
}

/// A transaction holding the client's throttle row, as a concurrent attempt from it does.
async fn hold_the_attempts_of_the_client(
    install: &Install,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut transaction = install.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM sign_in_throttle WHERE key = $1 FOR UPDATE")
        .bind(&client_key(install)[..])
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction
}

/// Leaves the client's row as an attempt begun after the waiting one leaves it when it is
/// allowed: counted, with no wait beyond its own moment.
async fn attempt_later_once_waited_on(
    install: &Install,
    mut transaction: sqlx::Transaction<'static, sqlx::Postgres>,
) {
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *transaction)
        .await
        .unwrap();
    let waiting = "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))";
    while sqlx::query_scalar::<_, i64>(waiting)
        .bind(holder)
        .fetch_one(&install.pool)
        .await
        .unwrap()
        == 0
    {
        tokio::task::yield_now().await;
    }
    sqlx::query(
        "UPDATE sign_in_throttle
         SET attempts = attempts + 1, last_attempt_at = clock_timestamp(),
             waits_until = clock_timestamp()
         WHERE key = $1",
    )
    .bind(&client_key(install)[..])
    .execute(&mut *transaction)
    .await
    .unwrap();
    transaction.commit().await.unwrap();
}

#[tokio::test]
async fn an_unknown_name_waits_exactly_as_a_known_one_does() {
    let install = install().await;
    let unknown = format!("nobody-{}", uuid::Uuid::now_v7().simple());
    for _ in 0..5 {
        send(&install, sign_in_request(&unknown, "wrong")).await;
    }

    let answer = send(&install, sign_in_request(&unknown, "wrong")).await;

    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn the_throttle_keeps_no_name_that_was_typed() {
    let install = install().await;
    let typed = format!("hunter2-{}", uuid::Uuid::now_v7().simple());
    send(&install, sign_in_request(&typed, "wrong")).await;

    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sign_in_throttle WHERE position(convert_to($1, 'UTF8') IN key) > 0",
    )
    .bind(&typed)
    .fetch_one(&install.pool)
    .await
    .unwrap();

    assert_eq!(kept, 0);
}

#[tokio::test]
async fn refuses_a_sign_in_larger_than_a_name_and_a_password_need() {
    let install = install().await;

    let answer = send(&install, sign_in_request("alex", &"a".repeat(16 * 1024))).await;

    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
}

async fn sessions_of(install: &Install, name: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM session WHERE principal_id = (SELECT id FROM principal WHERE name = $1)",
    )
    .bind(name)
    .fetch_one(&install.pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn maintenance_closes_the_sessions_past_their_lifetime_and_only_those() {
    let install = install().await;
    let ended = principal(&install).await;
    let live = principal(&install).await;
    let (cookie, _) = sign_in(&install, &ended).await;
    sign_in(&install, &live).await;
    age_session(&install, &cookie, "9 hours", "9 hours").await;

    close_ended_sessions(
        &PostgresSessions::new(install.pool.clone()),
        SessionLifetime::default(),
    )
    .await
    .unwrap();

    assert_eq!(sessions_of(&install, &ended).await, 0);
    assert_eq!(sessions_of(&install, &live).await, 1);
}

#[tokio::test]
async fn maintenance_forgets_the_attempts_gone_quiet() {
    let install = install().await;
    let quiet = format!("quiet-{}", uuid::Uuid::now_v7().simple());
    let recent = format!("recent-{}", uuid::Uuid::now_v7().simple());
    send(&install, sign_in_request(&quiet, "wrong")).await;
    send(&install, sign_in_request(&recent, "wrong")).await;
    let quiet_key = vauban_identity::domain::ThrottleKey::for_name(&quiet).0;
    sqlx::query(
        "UPDATE sign_in_throttle SET last_attempt_at = now() - interval '25 hours' WHERE key = $1",
    )
    .bind(&quiet_key[..])
    .execute(&install.pool)
    .await
    .unwrap();

    forget_quiet_attempts(&PostgresSignInThrottle::new(install.pool.clone()))
        .await
        .unwrap();

    let held = |name: String| {
        let pool = install.pool.clone();
        async move {
            let key = vauban_identity::domain::ThrottleKey::for_name(&name).0;
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM sign_in_throttle WHERE key = $1")
                .bind(&key[..])
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    assert_eq!(held(quiet).await, 0);
    assert_eq!(held(recent).await, 1);
}

#[tokio::test]
async fn a_guesser_who_pauses_a_quarter_of_an_hour_still_waits_longer_each_time() {
    let install = install().await;
    let name = principal(&install).await;
    for _ in 0..6 {
        send(&install, sign_in_request(&name, "wrong")).await;
    }
    let key = vauban_identity::domain::ThrottleKey::for_name(&name).0;
    sqlx::query(
        "UPDATE sign_in_throttle
         SET last_attempt_at = now() - interval '16 minutes', waits_until = now() - interval '1 second'
         WHERE key = $1",
    )
    .bind(&key[..])
    .execute(&install.pool)
    .await
    .unwrap();

    let answer = send(&install, sign_in_request(&name, "wrong")).await;

    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(answer.retry_after.as_deref(), Some("60"));
}

#[tokio::test]
async fn refuses_an_unsafe_request_that_says_twice_where_it_came_from() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;
    let mut request =
        sign_out_request(&cookie, Some("same-origin"), Some("https://vauban.example"));
    request
        .headers_mut()
        .append("sec-fetch-site", "cross-site".parse().unwrap());

    let answer = send(&install, request).await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

fn session_caller(install: &Install) -> SessionCaller<PostgresSessions> {
    SessionCaller::new(
        PostgresSessions::new(install.pool.clone()),
        SessionLifetime::default(),
    )
}

async fn caller_of(install: &Install, cookie_header: &str) -> Option<Caller> {
    session_caller(install)
        .caller(cookie_header)
        .await
        .expect("identity is available")
}

#[tokio::test]
async fn another_context_learns_the_session_s_principal_as_the_caller() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, answer) = sign_in(&install, &name).await;
    let principal: uuid::Uuid = answer.body["principal"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let caller = caller_of(&install, &format!("theme=dark; {cookie}")).await;

    assert_eq!(
        caller,
        Some(Caller::unscoped(PrincipalId::from_uuid(principal)))
    );
}

#[tokio::test]
async fn a_cookie_header_without_the_session_names_no_caller() {
    let install = install().await;

    assert_eq!(caller_of(&install, "theme=dark").await, None);
}

#[tokio::test]
async fn a_session_idle_past_its_limit_names_no_caller() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;
    age_session(&install, &cookie, "9 hours", "9 hours").await;

    assert_eq!(caller_of(&install, &cookie).await, None);
}

#[tokio::test]
async fn naming_the_caller_restarts_the_session_s_idle_limit_as_any_use_does() {
    let install = install().await;
    let name = principal(&install).await;
    let (cookie, _) = sign_in(&install, &name).await;
    age_session(&install, &cookie, "7 hours", "7 hours").await;

    caller_of(&install, &cookie).await;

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
