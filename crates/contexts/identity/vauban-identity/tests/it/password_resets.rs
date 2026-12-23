//! A forgotten password reset through a link an install administrator issues and hands over: it
//! works once, for a day, sets a new password and signs the person out everywhere.

use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_identity::application::{
    BreachedPasswords, Grants, LocalAuthorisation, appoint_install_administrator,
    bootstrap_principal, forget_expired_reset_links,
};
use vauban_identity::domain::{Grant, Password, SessionLifetime};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::breached_passwords::NoBreachCheck;
use vauban_identity::infrastructure::http::{self, PasswordResetsApi, SessionApi, TrustedProxies};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresPasswordResets, PostgresPrincipals, PostgresSessions,
    PostgresSignInThrottle,
};
use vauban_identity_contract::{Action, PrincipalId, Resource};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const ADMINISTRATOR_PASSWORD: &str = "correct horse battery staple";
const CHOSEN: &str = "violet tractor mumbles quietly";

async fn connect(variable: &str, default: &str) -> PgPool {
    let url = std::env::var(variable).unwrap_or_else(|_| default.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

struct Install {
    app: Router,
    pool: PgPool,
    audit: PgPool,
}

async fn install() -> Install {
    install_with(NoBreachCheck, None).await
}

/// An install people reach at `public_url`, where a reset link leads.
async fn install_reached_at(public_url: &str) -> Install {
    install_with(NoBreachCheck, Some(public_url)).await
}

async fn install_with(
    breaches: impl BreachedPasswords + 'static,
    public_url: Option<&str>,
) -> Install {
    let pool = connect("DATABASE_URL", APP).await;
    let audit = connect("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await;
    let session = SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        SessionLifetime::default(),
        TrustedProxies::default(),
    );
    let resets = PasswordResetsApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        PostgresPasswordResets::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
        TrustedProxies::default(),
    )
    .checking_breaches(breaches);
    let resets = match public_url {
        Some(public_url) => resets.linking_at(public_url),
        None => resets,
    };
    Install {
        app: crate::as_assembled(http::router(session).merge(http::password_resets_router(resets))),
        pool,
        audit,
    }
}

struct Answer {
    status: StatusCode,
    body: Value,
    text: String,
    cookie: Option<String>,
    cache_control: Option<String>,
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

fn a_name() -> String {
    format!("sam-{}", uuid::Uuid::now_v7().simple())
}

impl Install {
    async fn send_from(
        &self,
        client: SocketAddr,
        origin: &str,
        method: Method,
        path: &str,
        cookie: &str,
        body: Option<Value>,
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "vauban.example")
            .header(header::COOKIE, cookie)
            .header("sec-fetch-site", origin);
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let mut request = request
            .body(body.map_or_else(Body::empty, |json| Body::from(json.to_string())))
            .unwrap();
        request.extensions_mut().insert(ConnectInfo(client));
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let cookie = response.headers().get(header::SET_COOKIE).map(|value| {
            value
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned()
        });
        let cache_control = response
            .headers()
            .get(header::CACHE_CONTROL)
            .map(|value| value.to_str().unwrap().to_owned());
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        Answer {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            text: String::from_utf8_lossy(&bytes).into_owned(),
            cookie,
            cache_control,
        }
    }

    async fn send(&self, method: Method, path: &str, cookie: &str, body: Option<Value>) -> Answer {
        self.send_from(
            a_client_of_its_own(),
            "same-origin",
            method,
            path,
            cookie,
            body,
        )
        .await
    }

    async fn sign_in(&self, name: &str, password: &str) -> Answer {
        self.send(
            Method::POST,
            "/api/session",
            "",
            Some(json!({ "name": name, "password": password })),
        )
        .await
    }

    /// A principal of its own, signed in; answers its name and session cookie.
    async fn signed_in(&self) -> (String, String) {
        let name = format!("jordan-{}", uuid::Uuid::now_v7().simple());
        bootstrap_principal(
            &PostgresPrincipals::new(self.pool.clone()),
            &Argon2Passwords::new(1),
            &name.parse().unwrap(),
            &Password::new(ADMINISTRATOR_PASSWORD.to_owned()),
        )
        .await
        .unwrap();
        let cookie = self
            .sign_in(&name, ADMINISTRATOR_PASSWORD)
            .await
            .cookie
            .unwrap();
        (name, cookie)
    }

    /// An install administrator of its own; answers its name and session cookie.
    async fn administrator(&self) -> (String, String) {
        let (name, cookie) = self.signed_in().await;
        appoint_install_administrator(
            &PostgresPrincipals::new(self.pool.clone()),
            &PostgresGrants::new(self.pool.clone()),
            &name.parse().unwrap(),
        )
        .await
        .unwrap();
        (name, cookie)
    }

    async fn issue(&self, cookie: &str, name: &str) -> Answer {
        self.send(
            Method::POST,
            "/api/password-resets",
            cookie,
            Some(json!({ "name": name })),
        )
        .await
    }

    /// A person of their own who signs in with a password, and an administrator who issued a
    /// reset link for them; answers the person's name, the secret and the administrator's cookie.
    async fn issued(&self) -> (String, String, String) {
        let (_, administrator) = self.administrator().await;
        let (name, _) = self.signed_in().await;
        let issued = self.issue(&administrator, &name).await;
        let secret = issued.body["secret"].as_str().unwrap().to_owned();
        (name, secret, administrator)
    }

    async fn look_up(&self, secret: &str) -> Answer {
        self.send(
            Method::POST,
            "/api/password-reset-lookups",
            "",
            Some(json!({ "secret": secret })),
        )
        .await
    }

    async fn reset(&self, secret: &str, password: &str) -> Answer {
        self.send(
            Method::POST,
            "/api/password-reset-uses",
            "",
            Some(json!({ "secret": secret, "password": password })),
        )
        .await
    }

    async fn principal_named(&self, name: &str) -> uuid::Uuid {
        sqlx::query_scalar("SELECT id FROM principal WHERE name = $1")
            .bind(name)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// The codes recorded about `principal`, oldest first.
    async fn audited(&self, principal: uuid::Uuid) -> Vec<(String, String)> {
        sqlx::query_as(
            "SELECT code, outcome FROM audit_record WHERE principal = $1 ORDER BY recorded_at",
        )
        .bind(principal)
        .fetch_all(&self.audit)
        .await
        .unwrap()
    }

    /// Moves the reset link for `name` two days into the past, as the migration role may.
    async fn age_reset(&self, name: &str) {
        let owner = connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
        sqlx::query(
            "UPDATE password_reset SET expires_at = now() - interval '1 day'
             WHERE principal_id = (SELECT id FROM principal WHERE name = $1)",
        )
        .bind(name)
        .execute(&owner)
        .await
        .unwrap();
    }

    async fn is_signed_in(&self, cookie: &str) -> bool {
        self.send(Method::GET, "/api/session", cookie, None)
            .await
            .status
            == StatusCode::OK
    }
}

#[tokio::test]
async fn a_reset_link_s_secret_is_shown_once_and_never_listed() {
    let install = install().await;
    let (_, administrator) = install.administrator().await;
    let (name, _) = install.signed_in().await;

    let issued = install.issue(&administrator, &name).await;
    let listed = install
        .send(Method::GET, "/api/password-resets", &administrator, None)
        .await;

    assert_eq!(issued.status, StatusCode::CREATED);
    let secret = issued.body["secret"].as_str().expect("the secret, once");
    assert!(secret.len() >= 43);
    assert!(listed.text.contains(&name));
    assert!(!listed.text.contains(secret));
}

#[tokio::test]
async fn a_reset_link_carries_its_secret_in_the_fragment_under_the_public_url() {
    let install = install_reached_at("https://vauban.example/").await;
    let (_, administrator) = install.administrator().await;
    let (name, _) = install.signed_in().await;

    let issued = install.issue(&administrator, &name).await;

    let secret = issued.body["secret"].as_str().expect("the secret, once");
    assert_eq!(
        issued.body["link"],
        json!(format!("https://vauban.example/reset#{secret}"))
    );
}

#[tokio::test]
async fn only_an_install_administrator_may_issue_a_reset_link() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;
    let (name, _) = install.signed_in().await;

    let issued = install.issue(&cookie, &name).await;

    assert_eq!(issued.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn using_a_reset_link_sets_the_new_password() {
    let install = install().await;
    let (name, secret, _) = install.issued().await;

    let used = install.reset(&secret, CHOSEN).await;

    assert_eq!(used.status, StatusCode::NO_CONTENT);
    assert_eq!(
        install.sign_in(&name, CHOSEN).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        install.sign_in(&name, ADMINISTRATOR_PASSWORD).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn using_a_reset_link_signs_the_person_out_everywhere() {
    let install = install().await;
    let (_, administrator) = install.administrator().await;
    let (name, cookie) = install.signed_in().await;
    let issued = install.issue(&administrator, &name).await;

    install
        .reset(issued.body["secret"].as_str().unwrap(), CHOSEN)
        .await;

    assert!(!install.is_signed_in(&cookie).await);
}

#[tokio::test]
async fn a_reset_link_works_once() {
    let install = install().await;
    let (_, secret, _) = install.issued().await;
    install.reset(&secret, CHOSEN).await;

    let again = install
        .reset(&secret, "another sentence nobody guesses")
        .await;

    assert_eq!(
        (again.status, again.body["type"].clone()),
        (
            StatusCode::NOT_FOUND,
            json!("urn:vauban:problem:password-reset-invalid")
        )
    );
}

#[tokio::test]
async fn a_reset_link_is_refused_once_a_day_has_passed() {
    let install = install().await;
    let (name, secret, _) = install.issued().await;
    install.age_reset(&name).await;

    let used = install.reset(&secret, CHOSEN).await;

    assert_eq!(used.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_withdrawn_reset_link_cannot_be_used() {
    let install = install().await;
    let (name, secret, administrator) = install.issued().await;

    let withdrawn = install
        .send(
            Method::DELETE,
            &format!("/api/password-resets/{name}"),
            &administrator,
            None,
        )
        .await;
    let used = install.reset(&secret, CHOSEN).await;

    assert_eq!(
        (withdrawn.status, used.status),
        (StatusCode::NO_CONTENT, StatusCode::NOT_FOUND)
    );
}

#[tokio::test]
async fn a_short_password_is_refused_by_its_rule_and_the_link_kept() {
    let install = install().await;
    let (name, secret, _) = install.issued().await;

    let refused = install.reset(&secret, "short").await;
    let used = install.reset(&secret, CHOSEN).await;

    assert_eq!(
        (refused.body["type"].clone(), used.status),
        (
            json!("urn:vauban:problem:password-too-short"),
            StatusCode::NO_CONTENT
        )
    );
    assert_eq!(
        install.sign_in(&name, CHOSEN).await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn no_reset_link_is_issued_for_a_person_who_signs_in_through_a_provider() {
    let install = install().await;
    let (_, administrator) = install.administrator().await;
    let (name, _) = install.signed_in().await;
    sqlx::query(
        "INSERT INTO provider_identity (principal_id, issuer, subject)
         SELECT id, 'https://provider.example', $1 FROM principal WHERE name = $1",
    )
    .bind(&name)
    .execute(&connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await)
    .await
    .unwrap();

    let issued = install.issue(&administrator, &name).await;

    assert_eq!(
        (issued.status, issued.body["type"].clone()),
        (
            StatusCode::NOT_FOUND,
            json!("urn:vauban:problem:no-password-to-reset")
        )
    );
}

#[tokio::test]
async fn no_reset_link_is_issued_for_a_name_nobody_signs_in_with() {
    let install = install().await;
    let (_, administrator) = install.administrator().await;

    let issued = install.issue(&administrator, &a_name()).await;

    assert_eq!(issued.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_reset_link_whose_issuer_no_longer_administers_is_refused() {
    let install = install().await;
    let (administrator, cookie) = install.administrator().await;
    let (name, _) = install.signed_in().await;
    let issued = install.issue(&cookie, &name).await;
    let grants = PostgresGrants::new(install.pool.clone());
    let administrator = PrincipalId::from_uuid(install.principal_named(&administrator).await);
    grants
        .take_back(&Grant::new(administrator, Action::Administer, Resource::install()).unwrap())
        .await
        .unwrap();

    let used = install
        .reset(issued.body["secret"].as_str().unwrap(), CHOSEN)
        .await;

    assert_eq!(used.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn guessing_reset_secrets_from_one_client_makes_it_wait() {
    let install = install().await;
    let client = a_client_of_its_own();
    let guess = |_| {
        install.send_from(
            client,
            "same-origin",
            Method::POST,
            "/api/password-reset-uses",
            "",
            Some(json!({ "secret": "A".repeat(43), "password": CHOSEN })),
        )
    };
    for attempt in 0..50 {
        guess(attempt).await;
    }

    let answer = guess(50).await;

    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn issuing_using_and_withdrawing_a_reset_link_are_each_audited() {
    let install = install().await;
    let (name, secret, administrator) = install.issued().await;
    install.reset(&secret, CHOSEN).await;
    install.issue(&administrator, &name).await;
    install
        .send(
            Method::DELETE,
            &format!("/api/password-resets/{name}"),
            &administrator,
            None,
        )
        .await;

    let audited = install.audited(install.principal_named(&name).await).await;

    let codes: Vec<&str> = audited.iter().map(|(code, _)| code.as_str()).collect();
    assert_eq!(
        codes,
        [
            "password_reset_issued",
            "password_reset_used",
            "password_reset_issued",
            "password_reset_withdrawn"
        ]
    );
}

#[tokio::test]
async fn an_expired_reset_link_is_forgotten() {
    let install = install().await;
    let (name, _, _) = install.issued().await;
    install.age_reset(&name).await;

    let forgotten = forget_expired_reset_links(&PostgresPasswordResets::new(install.pool.clone()))
        .await
        .unwrap();

    assert!(forgotten >= 1);
}

#[tokio::test]
async fn looking_a_reset_link_up_names_the_person_it_is_for() {
    let install = install().await;
    let (name, secret, _) = install.issued().await;

    let found = install.look_up(&secret).await;

    assert_eq!(
        (found.status, found.body["name"].clone()),
        (StatusCode::OK, json!(name))
    );
}

#[tokio::test]
async fn looking_a_reset_link_up_leaves_it_to_be_used() {
    let install = install().await;
    let (_, secret, _) = install.issued().await;
    install.look_up(&secret).await;

    let used = install.reset(&secret, CHOSEN).await;

    assert_eq!(used.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_used_withdrawn_expired_unknown_or_orphaned_link_looks_up_alike() {
    let install = install().await;
    let (_, used, _) = install.issued().await;
    install.reset(&used, CHOSEN).await;
    let (withdrawn_name, withdrawn, administrator) = install.issued().await;
    install
        .send(
            Method::DELETE,
            &format!("/api/password-resets/{withdrawn_name}"),
            &administrator,
            None,
        )
        .await;
    let (expired_name, expired, _) = install.issued().await;
    install.age_reset(&expired_name).await;
    let (issuer, cookie) = install.administrator().await;
    let (orphaned_name, _) = install.signed_in().await;
    let orphaned = install.issue(&cookie, &orphaned_name).await.body["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let issuer = PrincipalId::from_uuid(install.principal_named(&issuer).await);
    PostgresGrants::new(install.pool.clone())
        .take_back(&Grant::new(issuer, Action::Administer, Resource::install()).unwrap())
        .await
        .unwrap();

    let mut answers: Vec<(StatusCode, Value)> = Vec::new();
    for secret in [used, withdrawn, expired, "A".repeat(43), orphaned] {
        let answer = install.look_up(&secret).await;
        answers.push((answer.status, answer.body));
    }

    let refusal = answers[0].clone();
    assert_eq!(refusal.0, StatusCode::NOT_FOUND);
    assert!(
        answers.iter().all(|answer| *answer == refusal),
        "{answers:?}"
    );
}

#[tokio::test]
async fn looking_reset_links_up_counts_against_the_same_guesses_as_using_them() {
    let install = install().await;
    let client = a_client_of_its_own();
    for _ in 0..50 {
        install
            .send_from(
                client,
                "same-origin",
                Method::POST,
                "/api/password-reset-lookups",
                "",
                Some(json!({ "secret": "A".repeat(43) })),
            )
            .await;
    }

    let used = install
        .send_from(
            client,
            "same-origin",
            Method::POST,
            "/api/password-reset-uses",
            "",
            Some(json!({ "secret": "A".repeat(43), "password": CHOSEN })),
        )
        .await;

    assert_eq!(used.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn two_uses_of_one_reset_link_sent_together_set_one_password() {
    let install = install().await;
    let (name, secret, _) = install.issued().await;
    let other = "another sentence nobody guesses";

    let (first, second) = tokio::join!(
        install.reset(&secret, CHOSEN),
        install.reset(&secret, other)
    );

    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::NO_CONTENT, StatusCode::NOT_FOUND]);
    let winner = if first.status == StatusCode::NO_CONTENT {
        CHOSEN
    } else {
        other
    };
    assert_eq!(
        install.sign_in(&name, winner).await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn using_a_reset_link_is_recorded_as_the_person_setting_their_own_password() {
    let install = install().await;
    let (name, secret, _) = install.issued().await;
    install.reset(&secret, CHOSEN).await;
    let person = install.principal_named(&name).await;

    let (actor, principal): (uuid::Uuid, uuid::Uuid) = sqlx::query_as(
        "SELECT actor, principal FROM audit_record
         WHERE principal = $1 AND code = 'password_reset_used'",
    )
    .bind(person)
    .fetch_one(&install.audit)
    .await
    .unwrap();

    assert_eq!((actor, principal), (person, person));
}

#[tokio::test]
async fn using_a_reset_link_leaves_the_person_s_api_tokens_working() {
    let install = install().await;
    let (name, secret, _) = install.issued().await;
    let person = install.principal_named(&name).await;
    sqlx::query(
        "INSERT INTO token (id, owner_id, name, kind, secret_hash, expires_at)
         VALUES ($1, $2, 'ci', 'personal', $3, now() + interval '1 day')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(person)
    .bind(uuid::Uuid::now_v7().as_bytes().to_vec())
    .execute(&install.pool)
    .await
    .unwrap();

    install.reset(&secret, CHOSEN).await;

    let live: i64 =
        sqlx::query_scalar("SELECT count(*) FROM token WHERE owner_id = $1 AND revoked_at IS NULL")
            .bind(person)
            .fetch_one(&install.pool)
            .await
            .unwrap();
    assert_eq!(live, 1);
}

#[tokio::test]
async fn a_reset_link_says_when_it_expires_as_the_database_keeps_it() {
    let install = install().await;
    let (_, administrator) = install.administrator().await;
    let (name, _) = install.signed_in().await;

    let issued = install.issue(&administrator, &name).await;

    let kept: f64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM expires_at)::float8 FROM password_reset
         WHERE principal_id = (SELECT id FROM principal WHERE name = $1)",
    )
    .bind(&name)
    .fetch_one(&install.pool)
    .await
    .unwrap();
    assert_eq!(issued.body["expiresAt"], json!(kept as u64));
}

#[tokio::test]
async fn an_issued_password_reset_is_answered_never_to_be_stored() {
    let install = install().await;
    let (_, administrator) = install.administrator().await;
    let (name, _) = install.signed_in().await;

    let issued = install.issue(&administrator, &name).await;

    assert_eq!(issued.cache_control.as_deref(), Some("no-store"));
}
