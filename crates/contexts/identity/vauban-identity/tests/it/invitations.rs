//! Joining by an administrator's invitation: a single-use link, valid seven days, that sets the
//! first password and activates the principal.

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
    bootstrap_principal, forget_expired_invitations,
};
use vauban_identity::domain::{Grant, Password, SessionLifetime};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::breached_passwords::{NoBreachCheck, PwnedPasswordsRange};
use vauban_identity::infrastructure::http::{self, InvitationsApi, SessionApi, TrustedProxies};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresInvitations, PostgresPrincipals, PostgresSessions,
    PostgresSignInThrottle,
};
use vauban_identity_contract::{Action, PrincipalId, Resource};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const ADMINISTRATOR_PASSWORD: &str = "correct horse battery staple";
/// A corpus that holds every password it is asked about.
struct EveryPasswordBreached;

impl BreachedPasswords for EveryPasswordBreached {
    async fn is_breached(&self, _: &Password) -> Option<bool> {
        Some(true)
    }
}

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
    install_checking(NoBreachCheck).await
}

/// An install people reach at `public_url`, where an invitation's link leads.
async fn install_reached_at(public_url: &str) -> Install {
    install_with(NoBreachCheck, Some(public_url)).await
}

/// An install whose chosen passwords are checked against `breaches`.
async fn install_checking(breaches: impl BreachedPasswords + 'static) -> Install {
    install_with(breaches, None).await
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
    let invitations = InvitationsApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        PostgresInvitations::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
        TrustedProxies::default(),
    )
    .checking_breaches(breaches);
    let invitations = match public_url {
        Some(public_url) => invitations.linking_at(public_url),
        None => invitations,
    };
    Install {
        app: crate::as_assembled(
            http::router(session).merge(http::invitations_router(invitations)),
        ),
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

    async fn invite(&self, cookie: &str, name: &str) -> Answer {
        self.send(
            Method::POST,
            "/api/invitations",
            cookie,
            Some(json!({ "name": name })),
        )
        .await
    }

    /// Invites a person of its own; answers the name and the secret.
    async fn invited(&self) -> (String, String) {
        let (_, cookie) = self.administrator().await;
        let name = a_name();
        let issued = self.invite(&cookie, &name).await;
        (name, issued.body["secret"].as_str().unwrap().to_owned())
    }

    async fn accept(&self, secret: &str, password: &str) -> Answer {
        self.send(
            Method::POST,
            "/api/invitation-acceptances",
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

    /// Moves the invitation for `name` eight days into the past, as the migration role may.
    async fn age_invitation(&self, name: &str) {
        let owner = connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
        sqlx::query(
            "UPDATE invitation SET expires_at = now() - interval '1 day'
             WHERE principal_id = (SELECT id FROM principal WHERE name = $1)",
        )
        .bind(name)
        .execute(&owner)
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn an_invitation_s_secret_is_shown_once_and_never_listed() {
    let install = install().await;
    let (_, cookie) = install.administrator().await;
    let name = a_name();

    let issued = install.invite(&cookie, &name).await;
    let listed = install
        .send(Method::GET, "/api/invitations", &cookie, None)
        .await;

    assert_eq!(issued.status, StatusCode::CREATED);
    let secret = issued.body["secret"].as_str().expect("the secret, once");
    assert!(secret.len() >= 43);
    assert_eq!(
        issued.body["accept"],
        json!({ "method": "POST", "href": "/api/invitation-acceptances" })
    );
    assert!(listed.text.contains(&name));
    assert!(!listed.text.contains(secret));
}

#[tokio::test]
async fn an_invitation_s_link_carries_its_secret_in_the_fragment_under_the_public_url() {
    let install = install_reached_at("https://vauban.example/").await;
    let (_, cookie) = install.administrator().await;

    let issued = install.invite(&cookie, &a_name()).await;

    let secret = issued.body["secret"].as_str().expect("the secret, once");
    assert_eq!(
        issued.body["link"],
        json!(format!("https://vauban.example/join#{secret}"))
    );
}

#[tokio::test]
async fn an_invitation_names_no_link_where_no_public_url_is_set() {
    let install = install().await;
    let (_, cookie) = install.administrator().await;

    let issued = install.invite(&cookie, &a_name()).await;

    assert_eq!(issued.body.get("link"), None);
}

#[tokio::test]
async fn only_an_install_administrator_may_invite() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;

    let issued = install.invite(&cookie, &a_name()).await;

    assert_eq!(issued.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_invitation_for_a_name_already_taken_is_refused() {
    let install = install().await;
    let (administrator, cookie) = install.administrator().await;

    let issued = install.invite(&cookie, &administrator).await;

    assert_eq!(issued.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn an_invitation_for_a_name_outside_the_rule_is_refused_in_a_sentence_for_a_person() {
    let install = install().await;
    let (_, cookie) = install.administrator().await;

    let issued = install.invite(&cookie, "Jordan Lee").await;

    assert_eq!(issued.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        issued.body["detail"],
        "A name uses only lowercase letters, digits, dots, underscores and hyphens, \
         starting with a letter or a digit."
    );
}

#[tokio::test]
async fn an_invited_person_cannot_sign_in_before_accepting() {
    let install = install().await;
    let (name, _) = install.invited().await;

    let signed_in = install.sign_in(&name, CHOSEN).await;

    assert_eq!(signed_in.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn accepting_sets_the_password_and_signs_the_person_in() {
    let install = install().await;
    let (name, secret) = install.invited().await;

    let accepted = install.accept(&secret, CHOSEN).await;
    let signed_in_again = install.sign_in(&name, CHOSEN).await;

    assert_eq!(accepted.status, StatusCode::CREATED);
    assert!(accepted.cookie.is_some());
    assert_eq!(accepted.body["principal"]["name"], name.as_str());
    assert_eq!(signed_in_again.status, StatusCode::CREATED);
}

#[tokio::test]
async fn an_invitation_works_once() {
    let install = install().await;
    let (_, secret) = install.invited().await;
    install.accept(&secret, CHOSEN).await;

    let again = install
        .accept(&secret, "another passphrase entirely mine")
        .await;

    assert_eq!(again.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn two_acceptances_sent_together_set_one_password() {
    let install = install().await;
    let (_, secret) = install.invited().await;

    let (first, second) = tokio::join!(
        install.accept(&secret, CHOSEN),
        install.accept(&secret, "another passphrase entirely mine"),
    );

    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::NOT_FOUND]);
}

#[tokio::test]
async fn an_invitation_is_refused_once_seven_days_have_passed() {
    let install = install().await;
    let (name, secret) = install.invited().await;
    install.age_invitation(&name).await;

    let accepted = install.accept(&secret, CHOSEN).await;

    assert_eq!(accepted.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_short_password_is_refused_by_its_rule_and_the_invitation_kept() {
    let install = install().await;
    let (_, secret) = install.invited().await;

    let refused = install.accept(&secret, "qX7#pL9!vR2@kM").await;
    let accepted = install.accept(&secret, CHOSEN).await;

    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:password-too-short"
    );
    assert_eq!(accepted.status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_guessable_password_is_refused_with_suggestions_and_never_echoed() {
    let install = install().await;
    let (_, secret) = install.invited().await;

    let refused = install.accept(&secret, "Password12345678!").await;

    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:password-guessable"
    );
    assert!(refused.body["suggestions"].is_array());
    assert!(!refused.text.contains("Password12345678!"));
}

#[tokio::test]
async fn a_password_made_of_the_person_s_own_name_is_refused() {
    let install = install().await;
    let (name, secret) = install.invited().await;

    let refused = install.accept(&secret, &format!("{name}{name}")).await;

    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:password-guessable"
    );
}

#[tokio::test]
async fn a_withdrawn_invitation_cannot_be_accepted_and_frees_the_name() {
    let install = install().await;
    let (_, cookie) = install.administrator().await;
    let name = a_name();
    let secret = install.invite(&cookie, &name).await.body["secret"]
        .as_str()
        .unwrap()
        .to_owned();

    let withdrawn = install
        .send(
            Method::DELETE,
            &format!("/api/invitations/{name}"),
            &cookie,
            None,
        )
        .await;
    let accepted = install.accept(&secret, CHOSEN).await;
    let invited_again = install.invite(&cookie, &name).await;

    assert_eq!(withdrawn.status, StatusCode::NO_CONTENT);
    assert_eq!(accepted.status, StatusCode::NOT_FOUND);
    assert_eq!(invited_again.status, StatusCode::CREATED);
}

#[tokio::test]
async fn withdrawing_never_removes_an_active_principal() {
    let install = install().await;
    let (administrator, cookie) = install.administrator().await;

    let withdrawn = install
        .send(
            Method::DELETE,
            &format!("/api/invitations/{administrator}"),
            &cookie,
            None,
        )
        .await;
    let signed_in = install
        .sign_in(&administrator, ADMINISTRATOR_PASSWORD)
        .await;

    assert_eq!(withdrawn.status, StatusCode::NOT_FOUND);
    assert_eq!(signed_in.status, StatusCode::CREATED);
}

#[tokio::test]
async fn an_acceptance_sent_from_another_origin_is_refused() {
    let install = install().await;
    let (_, secret) = install.invited().await;

    let accepted = install
        .send_from(
            a_client_of_its_own(),
            "same-site",
            Method::POST,
            "/api/invitation-acceptances",
            "",
            Some(json!({ "secret": secret, "password": CHOSEN })),
        )
        .await;

    assert_eq!(accepted.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn guessing_invitation_secrets_from_one_client_makes_it_wait() {
    let install = install().await;
    let client = a_client_of_its_own();
    let guess = |_| {
        install.send_from(
            client,
            "same-origin",
            Method::POST,
            "/api/invitation-acceptances",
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
async fn an_invitation_whose_inviter_no_longer_administers_is_refused() {
    let install = install().await;
    let (inviter, cookie) = install.administrator().await;
    let name = a_name();
    let secret = install.invite(&cookie, &name).await.body["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let grants = PostgresGrants::new(install.pool.clone());
    let inviter = PrincipalId::from_uuid(install.principal_named(&inviter).await);
    grants
        .take_back(&Grant::new(inviter, Action::Administer, Resource::install()).unwrap())
        .await
        .unwrap();

    let accepted = install.accept(&secret, CHOSEN).await;

    assert_eq!(accepted.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn what_an_invited_person_receives_as_declared_is_audited() {
    let install = install().await;
    let (_, cookie) = install.administrator().await;
    let name = a_name();
    crate::newcomers::declares_a_grant_to(&install.pool, &name).await;
    let invitation = install.invite(&cookie, &name).await;
    let secret = invitation.body["secret"].as_str().unwrap().to_owned();

    install.accept(&secret, CHOSEN).await;

    let audited = install.audited(install.principal_named(&name).await).await;
    let received = (
        "declared_grants_received".to_owned(),
        "permitted".to_owned(),
    );
    assert_eq!(audited.last(), Some(&received));
}

#[tokio::test]
async fn issuing_accepting_and_withdrawing_are_each_audited() {
    let install = install().await;
    let (_, cookie) = install.administrator().await;
    let (accepted, withdrawn) = (a_name(), a_name());
    let secret = install.invite(&cookie, &accepted).await.body["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    install.accept(&secret, CHOSEN).await;
    install.invite(&cookie, &withdrawn).await;
    let withdrawn_id = install.principal_named(&withdrawn).await;
    install
        .send(
            Method::DELETE,
            &format!("/api/invitations/{withdrawn}"),
            &cookie,
            None,
        )
        .await;

    let permitted = |code: &str| (code.to_owned(), "permitted".to_owned());
    assert_eq!(
        install
            .audited(install.principal_named(&accepted).await)
            .await,
        [
            permitted("invitation_issued"),
            permitted("invitation_accepted")
        ]
    );
    assert_eq!(
        install.audited(withdrawn_id).await,
        [
            permitted("invitation_issued"),
            permitted("invitation_withdrawn")
        ]
    );
}

#[tokio::test]
async fn an_expired_invitation_is_forgotten_and_its_name_freed() {
    let install = install().await;
    let (_, cookie) = install.administrator().await;
    let name = a_name();
    install.invite(&cookie, &name).await;
    install.age_invitation(&name).await;

    let forgotten = forget_expired_invitations(&PostgresInvitations::new(install.pool.clone()))
        .await
        .unwrap();
    let invited_again = install.invite(&cookie, &name).await;

    assert!(forgotten >= 1);
    assert_eq!(invited_again.status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_password_known_from_a_breach_is_refused() {
    let install = install_checking(EveryPasswordBreached).await;
    let (_, secret) = install.invited().await;

    let refused = install.accept(&secret, CHOSEN).await;

    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.body["type"], "urn:vauban:problem:password-breached");
}

#[tokio::test]
async fn a_breach_corpus_that_cannot_be_reached_lets_the_estimator_decide() {
    let (_held, url) = crate::unreachable::refusing();
    let install = install_checking(PwnedPasswordsRange::new(&url)).await;
    let (_, secret) = install.invited().await;

    let accepted = install.accept(&secret, CHOSEN).await;

    assert_eq!(accepted.status, StatusCode::CREATED);
}

#[tokio::test]
async fn an_issued_invitation_is_answered_never_to_be_stored() {
    let install = install().await;
    let (_, cookie) = install.administrator().await;

    let issued = install.invite(&cookie, &a_name()).await;

    assert_eq!(issued.cache_control.as_deref(), Some("no-store"));
}
