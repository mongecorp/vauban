//! Joining by a sign-up an administrator approves: off by default, bounded per client address,
//! by age and by a ceiling.

use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_identity::application::{
    BreachedPasswords, DeclaredRepository, Filing, Grants, Holder, IdentityStoreError,
    LocalAuthorisation, Passwords, RepositoryDirectory, SignUps, appoint_install_administrator,
    bootstrap_principal, declare_repository_grants, forget_expired_sign_up_requests,
};
use vauban_identity::domain::{ClientEcosystem, Grant, Password, RepositoryShape, SessionLifetime};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::breached_passwords::NoBreachCheck;
use vauban_identity::infrastructure::http::{self, SessionApi, SignUpApi, TrustedProxies};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresPrincipals, PostgresSessions, PostgresSignInThrottle, PostgresSignUps,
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

/// A directory declaring the repositories of the test's own.
#[derive(Clone)]
struct Declared(Vec<DeclaredRepository>);

impl RepositoryDirectory for Declared {
    async fn id_of(&self, name: &str) -> Result<Option<uuid::Uuid>, IdentityStoreError> {
        Ok(self
            .0
            .iter()
            .find(|declared| declared.name == name)
            .map(|declared| declared.id))
    }

    async fn name_of(&self, id: uuid::Uuid) -> Result<Option<String>, IdentityStoreError> {
        Ok(self
            .0
            .iter()
            .find(|declared| declared.id == id)
            .map(|declared| declared.name.clone()))
    }

    async fn declared(&self) -> Result<Vec<DeclaredRepository>, IdentityStoreError> {
        Ok(self.0.clone())
    }
}

fn a_local_repository(name: &str) -> DeclaredRepository {
    DeclaredRepository {
        id: uuid::Uuid::now_v7(),
        name: name.to_owned(),
        ecosystem: ClientEcosystem::Oci,
        shape: RepositoryShape::Local,
        members: Vec::new(),
        is_in_service: true,
    }
}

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
    /// The repositories declared: `team/app`, then `released`.
    declared: Vec<DeclaredRepository>,
}

async fn install() -> Install {
    install_checking(NoBreachCheck).await
}

/// An install whose chosen passwords are checked against `breaches`.
async fn install_checking(breaches: impl BreachedPasswords + 'static) -> Install {
    let pool = connect("DATABASE_URL", APP).await;
    let audit = connect("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await;
    let session = SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        SessionLifetime::default(),
        TrustedProxies::default(),
    )
    .offering_sign_up(PostgresSignUps::new(pool.clone()));
    let declared = vec![
        a_local_repository("team/app"),
        a_local_repository("released"),
    ];
    let sign_up = SignUpApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        PostgresSignUps::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit.clone()),
        TrustedProxies::default(),
        Declared(declared.clone()),
    )
    .checking_breaches(breaches);
    Install {
        app: crate::as_assembled(http::router(session).merge(http::sign_up_router(sign_up))),
        pool,
        audit,
        declared,
    }
}

struct Answer {
    status: StatusCode,
    body: Value,
    text: String,
    cookie: Option<String>,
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
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        Answer {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            text: String::from_utf8_lossy(&bytes).into_owned(),
            cookie,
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

    async fn switch(&self, cookie: &str, is_open: bool) -> Answer {
        self.send(
            Method::PUT,
            "/api/sign-up",
            cookie,
            Some(json!({ "isOpen": is_open })),
        )
        .await
    }

    /// Opens sign-up as an administrator of its own; answers its session cookie.
    async fn opened(&self) -> String {
        let (_, cookie) = self.administrator().await;
        self.switch(&cookie, true).await;
        cookie
    }

    async fn request_from(&self, client: SocketAddr, name: &str, password: &str) -> Answer {
        self.send_from(
            client,
            "same-origin",
            Method::POST,
            "/api/sign-up-requests",
            "",
            Some(json!({ "name": name, "password": password })),
        )
        .await
    }

    async fn request(&self, name: &str, password: &str) -> Answer {
        self.request_from(a_client_of_its_own(), name, password)
            .await
    }

    async fn approve(&self, cookie: &str, name: &str) -> Answer {
        self.send(
            Method::POST,
            &format!("/api/sign-up-requests/{name}/approval"),
            cookie,
            None,
        )
        .await
    }

    async fn decline(&self, cookie: &str, name: &str) -> Answer {
        self.send(
            Method::DELETE,
            &format!("/api/sign-up-requests/{name}"),
            cookie,
            None,
        )
        .await
    }

    /// Declares what `name` is granted on the declared repository at `index`.
    async fn declares(&self, index: usize, name: &str, actions: &[Action]) {
        let declared: Vec<_> = actions
            .iter()
            .map(|action| (*action, Holder::Named(name.to_owned())))
            .collect();
        let repository = Resource::repository(self.declared[index].id);
        declare_repository_grants(
            &PostgresGrants::new(self.pool.clone()),
            repository,
            &declared,
        )
        .await
        .expect("the grants are declared");
    }

    async fn pending_request(&self, cookie: &str, name: &str) -> Value {
        let listed = self
            .send(Method::GET, "/api/sign-up-requests", cookie, None)
            .await;
        let requests = listed.body["requests"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        requests
            .into_iter()
            .find(|request| request["name"] == name)
            .expect("the request is pending")
    }

    async fn anonymous_session(&self) -> Answer {
        self.send(Method::GET, "/api/session", "", None).await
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

    /// Moves the request by `name` 31 days into the past, as the migration role may.
    async fn age_request(&self, name: &str) {
        let owner = connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
        sqlx::query(
            "UPDATE sign_up_request SET requested_at = now() - interval '31 days'
             WHERE principal_id = (SELECT id FROM principal WHERE name = $1)",
        )
        .bind(name)
        .execute(&owner)
        .await
        .unwrap();
    }

    async fn is_named(&self, name: &str) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM principal WHERE name = $1)")
            .bind(name)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

// Each test toggles the one install-wide switch, so they run one at a time.
static SWITCH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn with_sign_up_closed_a_request_is_refused_and_not_offered() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    let (_, cookie) = install.administrator().await;
    install.switch(&cookie, false).await;
    let name = a_name();

    let requested = install.request(&name, CHOSEN).await;
    let session = install.anonymous_session().await;

    assert_eq!(requested.status, StatusCode::FORBIDDEN);
    assert_eq!(requested.body["type"], "urn:vauban:problem:sign-up-closed");
    assert!(session.body["affordances"]["signUp"].is_null());
    assert!(!install.is_named(&name).await);
}

#[tokio::test]
async fn a_name_outside_the_rule_is_refused_in_a_sentence_for_a_person() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    install.opened().await;

    let requested = install.request("Jordan Lee", CHOSEN).await;

    assert_eq!(requested.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        requested.body["detail"],
        "A name uses only lowercase letters, digits, dots, underscores and hyphens, \
         starting with a letter or a digit."
    );
}

#[tokio::test]
async fn a_short_password_is_refused_with_the_rule_as_the_field_states_it() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    install.opened().await;

    let requested = install.request(&a_name(), &"violet ".repeat(2)).await;

    assert_eq!(requested.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        requested.body["detail"],
        "Too short: at least 15 characters. A few words you will remember work well."
    );
}

#[tokio::test]
async fn with_sign_up_open_the_signed_out_session_offers_it() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    install.opened().await;

    let session = install.anonymous_session().await;

    assert_eq!(session.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        session.body["affordances"]["signUp"],
        json!({ "method": "POST", "href": "/api/sign-up-requests" })
    );
}

#[tokio::test]
async fn only_an_install_administrator_may_open_sign_up() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    let (_, cookie) = install.signed_in().await;

    let switched = install.switch(&cookie, true).await;

    assert_eq!(switched.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_pending_request_cannot_sign_in() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    install.opened().await;
    let name = a_name();

    let requested = install.request(&name, CHOSEN).await;
    let signed_in = install.sign_in(&name, CHOSEN).await;

    assert_eq!(requested.status, StatusCode::ACCEPTED);
    assert_eq!(signed_in.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_approved_request_signs_in_with_the_password_it_chose() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    let cookie = install.opened().await;
    let name = a_name();
    install.request(&name, CHOSEN).await;

    let approved = install.approve(&cookie, &name).await;
    let signed_in = install.sign_in(&name, CHOSEN).await;

    assert_eq!(approved.status, StatusCode::NO_CONTENT);
    assert_eq!(signed_in.status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_declined_request_is_deleted_and_frees_the_name() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    let cookie = install.opened().await;
    let name = a_name();
    install.request(&name, CHOSEN).await;

    let declined = install.decline(&cookie, &name).await;

    assert_eq!(declined.status, StatusCode::NO_CONTENT);
    assert!(!install.is_named(&name).await);
}

#[tokio::test]
async fn only_an_install_administrator_may_approve() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    install.opened().await;
    let (_, cookie) = install.signed_in().await;
    let name = a_name();
    install.request(&name, CHOSEN).await;

    let approved = install.approve(&cookie, &name).await;

    assert_eq!(approved.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn pending_requests_are_listed_for_an_administrator_without_their_passwords() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    let cookie = install.opened().await;
    let name = a_name();
    install.request(&name, CHOSEN).await;

    let listed = install
        .send(Method::GET, "/api/sign-up-requests", &cookie, None)
        .await;

    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["isOpen"], true);
    assert!(listed.text.contains(&name));
    assert!(
        listed
            .text
            .contains(&format!("/api/sign-up-requests/{name}/approval"))
    );
    assert!(!listed.text.contains(CHOSEN));
}

#[tokio::test]
async fn a_pending_request_says_what_the_declaration_grants_its_name() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    let cookie = install.opened().await;
    let name = a_name();
    install
        .declares(0, &name, &[Action::Write, Action::Read])
        .await;
    install.declares(1, &name, &[Action::Read]).await;
    install.request(&name, CHOSEN).await;

    let pending = install.pending_request(&cookie, &name).await;

    assert_eq!(
        pending["granted"],
        json!([
            { "repository": "released", "actions": ["read"] },
            { "repository": "team/app", "actions": ["read", "write"] }
        ])
    );
}

#[tokio::test]
async fn a_pending_request_for_a_name_declared_nowhere_is_granted_nothing() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    let cookie = install.opened().await;
    let name = a_name();
    install.request(&name, CHOSEN).await;

    let pending = install.pending_request(&cookie, &name).await;

    assert_eq!(pending["granted"], json!([]));
}

#[tokio::test]
async fn a_request_for_a_name_already_taken_is_answered_alike_and_files_nothing() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    let cookie = install.opened().await;
    let (taken, _) = install.signed_in().await;

    let requested = install.request(&taken, CHOSEN).await;
    let listed = install
        .send(Method::GET, "/api/sign-up-requests", &cookie, None)
        .await;

    assert_eq!(requested.status, StatusCode::ACCEPTED);
    assert!(!listed.text.contains(&taken));
}

#[tokio::test]
async fn a_guessable_password_is_refused_before_anything_is_filed() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    install.opened().await;
    let name = a_name();

    let requested = install.request(&name, "Password12345678!").await;

    assert_eq!(requested.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        requested.body["type"],
        "urn:vauban:problem:password-guessable"
    );
    assert!(!install.is_named(&name).await);
}

#[tokio::test]
async fn a_client_files_three_requests_a_day() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    install.opened().await;
    let client = a_client_of_its_own();
    for _ in 0..3 {
        install.request_from(client, &a_name(), CHOSEN).await;
    }

    let fourth = install.request_from(client, &a_name(), CHOSEN).await;

    assert_eq!(fourth.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_request_sent_from_another_origin_is_refused() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    install.opened().await;

    let requested = install
        .send_from(
            a_client_of_its_own(),
            "cross-site",
            Method::POST,
            "/api/sign-up-requests",
            "",
            Some(json!({ "name": a_name(), "password": CHOSEN })),
        )
        .await;

    assert_eq!(requested.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn sign_up_closes_itself_when_whoever_opened_it_no_longer_administers() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    let (opener, cookie) = install.administrator().await;
    install.switch(&cookie, true).await;
    let opener = PrincipalId::from_uuid(install.principal_named(&opener).await);
    PostgresGrants::new(install.pool.clone())
        .take_back(&Grant::new(opener, Action::Administer, Resource::install()).unwrap())
        .await
        .unwrap();

    let requested = install.request(&a_name(), CHOSEN).await;

    assert_eq!(requested.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_request_unreviewed_for_thirty_days_is_forgotten() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    install.opened().await;
    let name = a_name();
    install.request(&name, CHOSEN).await;
    install.age_request(&name).await;

    let forgotten = forget_expired_sign_up_requests(&PostgresSignUps::new(install.pool.clone()))
        .await
        .unwrap();

    assert!(forgotten >= 1);
    assert!(!install.is_named(&name).await);
}

#[tokio::test]
async fn requesting_approving_and_declining_are_each_audited() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    let cookie = install.opened().await;
    let (approved, declined) = (a_name(), a_name());
    install.request(&approved, CHOSEN).await;
    install.request(&declined, CHOSEN).await;
    let declined_id = install.principal_named(&declined).await;
    install.approve(&cookie, &approved).await;
    install.decline(&cookie, &declined).await;

    let permitted = |code: &str| (code.to_owned(), "permitted".to_owned());
    assert_eq!(
        install
            .audited(install.principal_named(&approved).await)
            .await,
        [
            permitted("sign_up_requested"),
            permitted("sign_up_approved")
        ]
    );
    assert_eq!(
        install.audited(declined_id).await,
        [
            permitted("sign_up_requested"),
            permitted("sign_up_declined")
        ]
    );
}

#[tokio::test]
async fn what_an_approved_person_receives_as_declared_is_audited() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    let cookie = install.opened().await;
    let name = a_name();
    crate::newcomers::declares_a_grant_to(&install.pool, &name).await;
    install.request(&name, CHOSEN).await;

    install.approve(&cookie, &name).await;

    let audited = install.audited(install.principal_named(&name).await).await;
    let received = (
        "declared_grants_received".to_owned(),
        "permitted".to_owned(),
    );
    assert_eq!(audited.last(), Some(&received));
}

#[tokio::test]
async fn at_the_ceiling_a_request_files_nothing() {
    let install = install().await;
    let name = a_name();
    let password = Argon2Passwords::new(1)
        .hash(&Password::new(CHOSEN.to_owned()))
        .await
        .unwrap();

    let filing = PostgresSignUps::new(install.pool.clone())
        .file(&name.parse().unwrap(), &password, 0)
        .await
        .unwrap();

    assert_eq!(filing, Filing::Full);
    assert!(!install.is_named(&name).await);
}

#[tokio::test]
async fn a_request_with_a_password_known_from_a_breach_files_nothing() {
    let _switch = SWITCH.lock().await;
    let install = install_checking(EveryPasswordBreached).await;
    install.opened().await;
    let name = a_name();

    let requested = install.request(&name, CHOSEN).await;

    assert_eq!(
        requested.body["type"],
        "urn:vauban:problem:password-breached"
    );
    assert!(!install.is_named(&name).await);
}

#[tokio::test]
async fn a_password_known_from_a_breach_is_refused_in_a_sentence_for_a_person() {
    let _switch = SWITCH.lock().await;
    let install = install_checking(EveryPasswordBreached).await;
    install.opened().await;

    let requested = install.request(&a_name(), CHOSEN).await;

    assert_eq!(
        requested.body["detail"],
        "This password appears in a known data breach. Choose another."
    );
}

#[tokio::test]
async fn a_password_too_long_is_refused_by_what_went_wrong() {
    let _switch = SWITCH.lock().await;
    let install = install().await;
    install.opened().await;

    let requested = install.request(&a_name(), &"violet ".repeat(147)).await;

    assert_eq!(
        requested.body["detail"],
        "Too long: at most 1024 bytes. A shorter password will do."
    );
}
