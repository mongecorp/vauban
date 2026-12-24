//! `/api/principals/{name}/access`: an administrator ending a person's access in one step, and
//! giving it back.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_identity::application::{
    AccessError, DeclaredRepository, Grants, IdentityStoreError, Invitations, LocalAuthorisation,
    PasswordResets, PendingSessions, PersonAccess, Principals, RepositoryDirectory, Sessions,
    Tokens, appoint_install_administrator, bootstrap_principal,
};
use vauban_identity::domain::{
    ClientEcosystem, Grant, InvitationSecret, Password, RepositoryShape, ResetSecret,
    SessionLifetime, SessionSecret, TokenKind, TokenScope, TokenSecret, TokenTerms,
};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::http::{
    self, AccessApi, PasswordResetsApi, PrincipalsApi, SessionApi, TrustedProxies,
};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresInvitations, PostgresPasswordResets, PostgresPendingSessions,
    PostgresPersonAccess, PostgresPrincipals, PostgresSessions, PostgresSignInThrottle,
    PostgresTokens,
};
use vauban_identity::infrastructure::registry_token::{
    SecretBearerIdentity, SigningKeys, TokenIdentity,
};
use vauban_identity_contract::{Action, Authorisation, Identity, Outcome, PrincipalId, Resource};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const KEYS: &str = "2026-12=c2lnbmluZy1rZXktb25lLXRoYXQtaXMtbG9uZy1lbm91Z2g";
const PASSWORD: &str = "correct horse battery staple";
const CHOSEN: &str = "violet tractor mumbles quietly";
/// Long enough for a statement that waits for nothing to have run.
const A_MOMENT: Duration = Duration::from_millis(300);

async fn connect(variable: &str, default: &str) -> PgPool {
    let url = std::env::var(variable).unwrap_or_else(|_| default.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// A directory declaring one repository, of the test's own.
#[derive(Clone)]
struct Declared(DeclaredRepository);

impl RepositoryDirectory for Declared {
    async fn id_of(&self, _: &str) -> Result<Option<uuid::Uuid>, IdentityStoreError> {
        Ok(Some(self.0.id))
    }

    async fn name_of(&self, _: uuid::Uuid) -> Result<Option<String>, IdentityStoreError> {
        Ok(Some(self.0.name.clone()))
    }

    async fn declared(&self) -> Result<Vec<DeclaredRepository>, IdentityStoreError> {
        Ok(vec![self.0.clone()])
    }
}

struct Install {
    /// The one repository declared.
    repository: Resource,
    app: Router,
    pool: PgPool,
    audit: PgPool,
}

/// A principal of the test's own, and its session cookie.
struct Someone {
    name: String,
    id: PrincipalId,
    cookie: String,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

async fn install() -> Install {
    let pool = connect("DATABASE_URL", APP).await;
    let audit = connect("VAUBAN_AUDIT_DATABASE_URL", AUDIT_WRITER).await;
    let sessions = || PostgresSessions::new(pool.clone());
    let authorisation = || LocalAuthorisation::new(PostgresGrants::new(pool.clone()));
    let session = SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        sessions(),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        SessionLifetime::default(),
        TrustedProxies::default(),
    );
    let principals = PrincipalsApi::new(
        sessions(),
        SessionLifetime::default(),
        PostgresPrincipals::new(pool.clone()),
        authorisation(),
    );
    let resets = PasswordResetsApi::new(
        sessions(),
        SessionLifetime::default(),
        PostgresPasswordResets::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        authorisation(),
        PostgresAudit::new(audit.clone()),
        TrustedProxies::default(),
    );
    let declared = DeclaredRepository {
        id: uuid::Uuid::now_v7(),
        name: "team-a/api".to_owned(),
        ecosystem: ClientEcosystem::Oci,
        shape: RepositoryShape::Local,
        members: Vec::new(),
        is_in_service: true,
    };
    let access = AccessApi::new(
        sessions(),
        SessionLifetime::default(),
        PostgresPersonAccess::new(pool.clone()),
        Argon2Passwords::new(4),
        authorisation(),
        PostgresAudit::new(audit.clone()),
        Declared(declared.clone()),
    )
    .linking_at("https://vauban.example/");
    Install {
        repository: Resource::repository(declared.id),
        app: crate::as_assembled(
            http::router(session)
                .merge(http::principals_router(principals))
                .merge(http::password_resets_router(resets))
                .merge(http::access_router(access)),
        ),
        pool,
        audit,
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

fn terms(owner: PrincipalId) -> TokenTerms {
    TokenTerms::new(
        owner,
        "pipeline".parse().unwrap(),
        TokenKind::Personal,
        TokenScope::Everything,
        Duration::from_secs(24 * 60 * 60),
    )
    .unwrap()
}

impl Install {
    async fn send(&self, method: Method, path: &str, cookie: &str, body: Option<Value>) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "vauban.example")
            .header(header::COOKIE, cookie)
            .header("sec-fetch-site", "same-origin");
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let mut request = request
            .body(body.map_or_else(Body::empty, |json| Body::from(json.to_string())))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(a_client_of_its_own()));
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        Answer {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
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

    async fn someone_named(&self, name: String) -> Someone {
        let principals = PostgresPrincipals::new(self.pool.clone());
        bootstrap_principal(
            &principals,
            &Argon2Passwords::new(1),
            &name.parse().unwrap(),
            &Password::new(PASSWORD.to_owned()),
        )
        .await
        .unwrap();
        let id = principals
            .named(&name.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let signed_in = self.sign_in(&name, PASSWORD).await;
        let cookie = signed_in.headers[header::SET_COOKIE].to_str().unwrap();
        Someone {
            cookie: cookie.split(';').next().unwrap().to_owned(),
            name,
            id,
        }
    }

    async fn someone(&self) -> Someone {
        self.someone_named(format!("jordan-{}", uuid::Uuid::now_v7().simple()))
            .await
    }

    async fn administrator_named(&self, name: String) -> Someone {
        let someone = self.someone_named(name).await;
        appoint_install_administrator(
            &PostgresPrincipals::new(self.pool.clone()),
            &PostgresGrants::new(self.pool.clone()),
            &someone.name.parse().unwrap(),
        )
        .await
        .unwrap();
        someone
    }

    async fn administrator(&self) -> Someone {
        self.administrator_named(format!("alex-{}", uuid::Uuid::now_v7().simple()))
            .await
    }

    async fn end(&self, by: &Someone, name: &str) -> Answer {
        let path = format!("/api/principals/{name}/access");
        self.send(Method::DELETE, &path, &by.cookie, None).await
    }

    async fn restore(&self, by: &Someone, name: &str) -> Answer {
        let path = format!("/api/principals/{name}/access");
        self.send(Method::PUT, &path, &by.cookie, None).await
    }

    async fn held(&self, by: &Someone, name: &str) -> Answer {
        let path = format!("/api/principals/{name}/access");
        self.send(Method::GET, &path, &by.cookie, None).await
    }

    /// The names of the principals listed after `prefix` whose access has ended.
    async fn ended_after(&self, by: &Someone, prefix: &str) -> Vec<String> {
        let path = format!("/api/principals?accessEnded=true&after={prefix}");
        let page = self.send(Method::GET, &path, &by.cookie, None).await;
        serde_json::from_value::<Vec<Value>>(page.body["principals"].clone())
            .unwrap()
            .iter()
            .map(|principal| principal["name"].as_str().unwrap().to_owned())
            .filter(|name| name.starts_with(prefix))
            .collect()
    }

    /// A person whose access an administrator has ended, and that administrator.
    async fn ended(&self) -> (Someone, Someone) {
        let administrator = self.administrator().await;
        let person = self.someone().await;
        let ended = self.end(&administrator, &person.name).await;
        assert_eq!(ended.status, StatusCode::NO_CONTENT, "{}", ended.body);
        (person, administrator)
    }

    async fn session_status(&self, cookie: &str) -> StatusCode {
        self.send(Method::GET, "/api/session", cookie, None)
            .await
            .status
    }

    /// A token of `owner`'s; answers its secret and its id.
    async fn token_of(&self, owner: PrincipalId) -> (String, uuid::Uuid) {
        let secret = TokenSecret::generate();
        let token = PostgresTokens::new(self.pool.clone())
            .mint(&terms(owner), &secret.hash())
            .await
            .unwrap()
            .unwrap();
        (secret.to_text(), token.id)
    }

    /// Who a registry request is, read afresh each time.
    fn identity(&self) -> impl Identity {
        let tokens = || PostgresTokens::new(self.pool.clone());
        SecretBearerIdentity::new(
            TokenIdentity::new(tokens(), KEYS.parse().unwrap(), Duration::ZERO),
            tokens(),
            Duration::ZERO,
        )
    }

    async fn is_known(&self, bearer: &str) -> bool {
        self.identity().resolve(bearer).await.unwrap().is_some()
    }

    async fn issue_reset_link(&self, by: &Someone, name: &str) -> String {
        let issued = self
            .send(
                Method::POST,
                "/api/password-resets",
                &by.cookie,
                Some(json!({ "name": name })),
            )
            .await;
        issued.body["secret"].as_str().unwrap().to_owned()
    }

    async fn use_reset_link(&self, secret: &str) -> StatusCode {
        self.send(
            Method::POST,
            "/api/password-reset-uses",
            "",
            Some(json!({ "secret": secret, "password": CHOSEN })),
        )
        .await
        .status
    }

    /// The first principal listed after `prefix`.
    async fn first_listed(&self, by: &Someone, prefix: &str) -> Value {
        let page = self
            .send(
                Method::GET,
                &format!("/api/principals?after={prefix}"),
                &by.cookie,
                None,
            )
            .await;
        page.body["principals"][0].clone()
    }

    /// What was recorded about `principal`, oldest first: the code, the outcome and the actor.
    async fn audited(&self, principal: PrincipalId) -> Vec<(String, String, uuid::Uuid)> {
        sqlx::query_as(
            "SELECT code, outcome, actor FROM audit_record WHERE principal = $1 ORDER BY recorded_at",
        )
        .bind(principal.as_uuid())
        .fetch_all(&self.audit)
        .await
        .unwrap()
    }

    /// Ends the access of `principal` in a transaction left open for the test to commit.
    async fn ending(&self, principal: PrincipalId) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut transaction = self.pool.begin().await.unwrap();
        sqlx::query("UPDATE principal SET state = 'ended' WHERE id = $1")
            .bind(principal.as_uuid())
            .execute(&mut *transaction)
            .await
            .unwrap();
        transaction
    }

    async fn count(&self, query: &'static str, principal: PrincipalId) -> i64 {
        sqlx::query_scalar(query)
            .bind(principal.as_uuid())
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

async fn commit_in_a_moment(transaction: sqlx::Transaction<'static, sqlx::Postgres>) {
    tokio::time::sleep(A_MOMENT).await;
    transaction.commit().await.unwrap();
}

fn a_prefix() -> String {
    format!("access-{}-", uuid::Uuid::now_v7().simple())
}

#[tokio::test]
async fn ending_a_person_s_access_ends_their_sessions() {
    let install = install().await;
    let (person, _) = install.ended().await;

    assert_eq!(
        install.session_status(&person.cookie).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_person_whose_access_ended_cannot_sign_in_with_their_password() {
    let install = install().await;
    let (person, _) = install.ended().await;

    let refused = install.sign_in(&person.name, PASSWORD).await;

    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_sign_in_waiting_for_its_second_factor_ends_with_the_access() {
    let install = install().await;
    let administrator = install.administrator().await;
    let person = install.someone().await;
    let pending = PostgresPendingSessions::new(install.pool.clone());
    let waiting = SessionSecret::generate().hash();
    pending.open(&waiting, person.id).await.unwrap();

    install.end(&administrator, &person.name).await;

    assert!(pending.find(&waiting).await.unwrap().is_none());
}

#[tokio::test]
async fn a_token_of_a_person_whose_access_ended_stops_at_its_next_use() {
    let install = install().await;
    let administrator = install.administrator().await;
    let person = install.someone().await;
    let (secret, _) = install.token_of(person.id).await;
    assert!(install.is_known(&secret).await);

    install.end(&administrator, &person.name).await;

    assert!(!install.is_known(&secret).await);
}

#[tokio::test]
async fn a_registry_bearer_already_issued_stops_at_its_next_use() {
    let install = install().await;
    let administrator = install.administrator().await;
    let person = install.someone().await;
    let (_, token) = install.token_of(person.id).await;
    let keys: SigningKeys = KEYS.parse().unwrap();
    let bearer = keys.issue(person.id, Some(token));
    assert!(install.is_known(&bearer).await);

    install.end(&administrator, &person.name).await;

    assert!(!install.is_known(&bearer).await);
}

#[tokio::test]
async fn a_reset_link_waiting_for_a_person_stops_working_when_their_access_ends() {
    let install = install().await;
    let administrator = install.administrator().await;
    let person = install.someone().await;
    let secret = install.issue_reset_link(&administrator, &person.name).await;

    install.end(&administrator, &person.name).await;

    assert_eq!(install.use_reset_link(&secret).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_reset_link_an_administrator_issued_stops_working_when_their_access_ends() {
    let install = install().await;
    let administrator = install.administrator().await;
    let issuer = install.administrator().await;
    let person = install.someone().await;
    let secret = install.issue_reset_link(&issuer, &person.name).await;

    install.end(&administrator, &issuer.name).await;

    assert_eq!(install.use_reset_link(&secret).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_administrator_whose_access_ended_is_permitted_nothing() {
    let install = install().await;
    let administrator = install.administrator().await;
    let other = install.administrator().await;

    install.end(&administrator, &other.name).await;

    let decision = LocalAuthorisation::new(PostgresGrants::new(install.pool.clone()))
        .check(other.id, Action::Administer, Resource::install())
        .await
        .unwrap();
    assert_eq!(decision.outcome(), Outcome::Denied);
}

#[tokio::test]
async fn a_session_opened_as_the_access_ends_is_never_live() {
    let install = install().await;
    let person = install.someone().await;
    let sessions = PostgresSessions::new(install.pool.clone());
    let secret = SessionSecret::generate().hash();
    let ending = install.ending(person.id).await;

    let (opened, ()) = tokio::join!(
        sessions.open(&secret, person.id),
        commit_in_a_moment(ending)
    );

    opened.unwrap();
    let kept = "SELECT count(*) FROM session WHERE principal_id = $1";
    assert_eq!(install.count(kept, person.id).await, 1);
    assert!(sessions.find(&secret).await.unwrap().is_none());
}

#[tokio::test]
async fn a_second_step_completed_as_the_access_ends_opens_no_session() {
    use vauban_identity::application::SecondStepProof;
    let install = install().await;
    let person = install.someone().await;
    let sessions = PostgresSessions::new(install.pool.clone());
    let secret = SessionSecret::generate().hash();
    let ending = install.ending(person.id).await;

    let (opened, ()) = tokio::join!(
        sessions.open_after_second_step(&secret, person.id, SecondStepProof::RecoveryCode),
        commit_in_a_moment(ending)
    );

    opened.unwrap();
    let kept = "SELECT count(*) FROM session WHERE principal_id = $1";
    assert_eq!(install.count(kept, person.id).await, 1);
}

#[tokio::test]
async fn a_sign_in_left_pending_as_the_access_ends_opens_nothing() {
    let install = install().await;
    let person = install.someone().await;
    let pending = PostgresPendingSessions::new(install.pool.clone());
    let secret = SessionSecret::generate().hash();
    let ending = install.ending(person.id).await;

    let (opened, ()) = tokio::join!(pending.open(&secret, person.id), commit_in_a_moment(ending));

    opened.unwrap();
    let kept = "SELECT count(*) FROM pending_session WHERE principal_id = $1";
    assert_eq!(install.count(kept, person.id).await, 0);
}

#[tokio::test]
async fn a_token_minted_as_the_access_ends_is_not_kept() {
    let install = install().await;
    let person = install.someone().await;
    let tokens = PostgresTokens::new(install.pool.clone());
    let (terms, secret) = (terms(person.id), TokenSecret::generate().hash());
    let ending = install.ending(person.id).await;

    let (minted, ()) = tokio::join!(tokens.mint(&terms, &secret), commit_in_a_moment(ending));

    assert!(minted.is_err());
    let kept = "SELECT count(*) FROM token WHERE owner_id = $1";
    assert_eq!(install.count(kept, person.id).await, 0);
}

#[tokio::test]
async fn a_reset_link_issued_as_the_access_ends_is_not_kept() {
    let install = install().await;
    let person = install.someone().await;
    let resets = PostgresPasswordResets::new(install.pool.clone());
    let (name, secret) = (person.name.parse().unwrap(), ResetSecret::generate().hash());
    let ending = install.ending(person.id).await;

    let (issued, ()) = tokio::join!(
        resets.issue(&name, person.id, &secret, Duration::from_secs(60)),
        commit_in_a_moment(ending)
    );

    assert_eq!(issued.unwrap(), None);
}

#[tokio::test]
async fn a_session_left_behind_by_ended_access_opens_nothing() {
    let install = install().await;
    let person = install.someone().await;

    install.ending(person.id).await.commit().await.unwrap();

    assert_eq!(
        install.session_status(&person.cookie).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_pending_sign_in_left_behind_by_ended_access_opens_nothing() {
    let install = install().await;
    let person = install.someone().await;
    let pending = PostgresPendingSessions::new(install.pool.clone());
    let waiting = SessionSecret::generate().hash();
    pending.open(&waiting, person.id).await.unwrap();

    install.ending(person.id).await.commit().await.unwrap();

    assert!(pending.find(&waiting).await.unwrap().is_none());
}

#[tokio::test]
async fn a_token_left_behind_by_ended_access_names_nobody() {
    let install = install().await;
    let person = install.someone().await;
    let (secret, _) = install.token_of(person.id).await;

    install.ending(person.id).await.commit().await.unwrap();

    assert!(!install.is_known(&secret).await);
}

#[tokio::test]
async fn a_registry_bearer_left_behind_by_ended_access_names_nobody() {
    let install = install().await;
    let person = install.someone().await;
    let (_, token) = install.token_of(person.id).await;
    let keys: SigningKeys = KEYS.parse().unwrap();

    install.ending(person.id).await.commit().await.unwrap();

    assert!(!install.is_known(&keys.issue(person.id, Some(token))).await);
}

#[tokio::test]
async fn nobody_ends_their_own_access() {
    let install = install().await;
    let administrator = install.administrator().await;

    let refused = install.end(&administrator, &administrator.name).await;

    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.body["type"], "urn:vauban:problem:own-access");
    assert_eq!(
        install.session_status(&administrator.cookie).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn two_administrators_ending_each_other_leave_one_of_them() {
    let install = install().await;
    let (one, other) = (install.administrator().await, install.administrator().await);
    let access = PostgresPersonAccess::new(install.pool.clone());
    let (one_s, other_s) = (one.name.parse().unwrap(), other.name.parse().unwrap());

    let (_, _) = tokio::join!(access.end(&one_s, other.id), access.end(&other_s, one.id));

    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM principal WHERE id = ANY($1) AND state = 'active'",
    )
    .bind([one.id.as_uuid(), other.id.as_uuid()])
    .fetch_one(&install.pool)
    .await
    .unwrap();
    assert_eq!(left, 1);
}

#[tokio::test]
async fn an_administrator_whose_access_ended_ends_nobody_s() {
    let install = install().await;
    let (ended, _) = install.ended().await;
    let person = install.someone().await;
    let access = PostgresPersonAccess::new(install.pool.clone());

    let refused = access.end(&person.name.parse().unwrap(), ended.id).await;

    assert!(matches!(refused, Err(AccessError::NotAdministrator)));
}

#[tokio::test]
async fn an_administrator_whose_access_ended_restores_nobody_s() {
    let install = install().await;
    let (ended, _) = install.ended().await;
    let access = PostgresPersonAccess::new(install.pool.clone());

    let refused = access
        .restore(
            &ended.name.parse().unwrap(),
            ended.id,
            &vauban_identity::domain::PasswordHash::new(String::new()),
            &ResetSecret::generate().hash(),
        )
        .await;

    assert!(matches!(refused, Err(AccessError::NotAdministrator)));
}

#[tokio::test]
async fn a_restored_person_signs_in_with_the_password_they_choose_through_the_new_link() {
    let install = install().await;
    let (person, administrator) = install.ended().await;

    let restored = install.restore(&administrator, &person.name).await;

    assert_eq!(restored.status, StatusCode::OK, "{}", restored.body);
    let secret = restored.body["resetLink"]["secret"]
        .as_str()
        .expect("a link to choose a password through");
    assert_eq!(
        restored.body["resetLink"]["link"],
        json!(format!("https://vauban.example/reset#{secret}"))
    );
    assert_eq!(install.use_reset_link(secret).await, StatusCode::NO_CONTENT);
    assert_eq!(
        install.sign_in(&person.name, CHOSEN).await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn the_link_restoring_a_person_s_access_is_kept_out_of_every_cache() {
    let install = install().await;
    let (person, administrator) = install.ended().await;

    let restored = install.restore(&administrator, &person.name).await;

    assert_eq!(restored.headers[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn a_restored_person_does_not_sign_in_with_the_password_they_had() {
    let install = install().await;
    let (person, administrator) = install.ended().await;

    install.restore(&administrator, &person.name).await;

    assert_eq!(
        install.sign_in(&person.name, PASSWORD).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn restoring_a_person_s_access_revives_no_session_and_no_token() {
    let install = install().await;
    let administrator = install.administrator().await;
    let person = install.someone().await;
    let (secret, _) = install.token_of(person.id).await;
    install.end(&administrator, &person.name).await;

    install.restore(&administrator, &person.name).await;

    assert!(!install.is_known(&secret).await);
    assert_eq!(
        install.session_status(&person.cookie).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_person_restored_who_signs_in_through_a_provider_is_issued_no_link() {
    let install = install().await;
    let (person, administrator) = install.ended().await;
    sqlx::query(
        "INSERT INTO provider_identity (principal_id, issuer, subject)
         VALUES ($1, 'https://provider.example', $2)",
    )
    .bind(person.id.as_uuid())
    .bind(&person.name)
    .execute(&install.pool)
    .await
    .unwrap();

    let restored = install.restore(&administrator, &person.name).await;

    assert_eq!(restored.status, StatusCode::OK, "{}", restored.body);
    assert_eq!(restored.body, json!({}));
}

#[tokio::test]
async fn the_name_of_a_person_whose_access_ended_stays_taken() {
    let install = install().await;
    let (person, administrator) = install.ended().await;

    let invited = PostgresInvitations::new(install.pool.clone())
        .issue(
            &person.name.parse().unwrap(),
            administrator.id,
            &InvitationSecret::generate().hash(),
            Duration::from_secs(60),
        )
        .await
        .unwrap();

    assert!(invited.is_none());
}

#[tokio::test]
async fn ending_and_restoring_are_audited_as_the_administrator_s() {
    let install = install().await;
    let (person, administrator) = install.ended().await;

    install.restore(&administrator, &person.name).await;

    let by = administrator.id.as_uuid();
    assert_eq!(
        install.audited(person.id).await,
        [
            ("access_ended".to_owned(), "permitted".to_owned(), by),
            ("access_restored".to_owned(), "permitted".to_owned(), by),
            (
                "password_reset_issued".to_owned(),
                "permitted".to_owned(),
                by
            ),
        ]
    );
}

#[tokio::test]
async fn ending_a_person_s_access_takes_a_session_proven_afresh() {
    let install = install().await;
    let administrator = install.administrator().await;
    let person = install.someone().await;
    let owner = connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    sqlx::query(
        "UPDATE session SET second_step_at = now() - interval '6 minutes' WHERE principal_id = $1",
    )
    .bind(administrator.id.as_uuid())
    .execute(&owner)
    .await
    .unwrap();

    let refused = install.end(&administrator, &person.name).await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(install.session_status(&person.cookie).await, StatusCode::OK);
}

#[tokio::test]
async fn only_an_install_administrator_ends_a_person_s_access() {
    let install = install().await;
    let (someone, person) = (install.someone().await, install.someone().await);

    let refused = install.end(&someone, &person.name).await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:not-install-administrator"
    );
}

#[tokio::test]
async fn only_an_install_administrator_restores_a_person_s_access() {
    let install = install().await;
    let (person, _) = install.ended().await;
    let someone = install.someone().await;

    let refused = install.restore(&someone, &person.name).await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ending_access_takes_a_session() {
    let install = install().await;
    let person = install.someone().await;

    let refused = install
        .send(
            Method::DELETE,
            &format!("/api/principals/{}/access", person.name),
            "",
            None,
        )
        .await;

    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn access_already_ended_is_not_ended_again() {
    let install = install().await;
    let (person, administrator) = install.ended().await;

    let refused = install.end(&administrator, &person.name).await;

    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(
        refused.body["type"],
        "urn:vauban:problem:access-already-ended"
    );
}

#[tokio::test]
async fn access_that_has_not_ended_is_not_restored() {
    let install = install().await;
    let administrator = install.administrator().await;
    let person = install.someone().await;

    let refused = install.restore(&administrator, &person.name).await;

    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.body["type"], "urn:vauban:problem:access-not-ended");
    assert_eq!(
        install.sign_in(&person.name, PASSWORD).await.status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn a_service_account_is_no_person_whose_access_ends() {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple());
    PostgresPrincipals::new(install.pool.clone())
        .create_service(&name.parse().unwrap())
        .await
        .unwrap();

    let missing = install.end(&administrator, &name).await;

    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_administrator_is_offered_to_end_another_person_s_access() {
    let install = install().await;
    let prefix = a_prefix();
    let administrator = install.administrator().await;
    let person = install.someone_named(format!("{prefix}a")).await;

    let listed = install.first_listed(&administrator, &prefix).await;

    assert_eq!(listed["accessEnded"], json!(false));
    assert_eq!(
        listed["affordances"]["endAccess"],
        json!({ "method": "DELETE", "href": format!("/api/principals/{}/access", person.name) })
    );
    assert_eq!(listed["affordances"].get("restoreAccess"), None);
}

#[tokio::test]
async fn an_administrator_is_not_offered_to_end_their_own_access() {
    let install = install().await;
    let prefix = a_prefix();
    let administrator = install.administrator_named(format!("{prefix}a")).await;

    let listed = install.first_listed(&administrator, &prefix).await;

    assert_eq!(listed["name"], json!(administrator.name));
    assert_eq!(listed["affordances"].get("endAccess"), None);
}

#[tokio::test]
async fn an_administrator_is_not_offered_to_end_a_service_account_s_access() {
    let install = install().await;
    let prefix = a_prefix();
    let administrator = install.administrator().await;
    PostgresPrincipals::new(install.pool.clone())
        .create_service(&format!("{prefix}a").parse().unwrap())
        .await
        .unwrap();

    let listed = install.first_listed(&administrator, &prefix).await;

    assert_eq!(listed["kind"], json!("service"));
    assert_eq!(listed["affordances"].get("endAccess"), None);
}

#[tokio::test]
async fn a_person_whose_access_ended_stays_listed_with_the_offer_to_restore_it() {
    let install = install().await;
    let prefix = a_prefix();
    let administrator = install.administrator().await;
    let person = install.someone_named(format!("{prefix}a")).await;
    install.end(&administrator, &person.name).await;

    let listed = install.first_listed(&administrator, &prefix).await;

    assert_eq!(listed["name"], json!(person.name));
    assert_eq!(listed["accessEnded"], json!(true));
    assert_eq!(
        listed["affordances"]["restoreAccess"],
        json!({ "method": "PUT", "href": format!("/api/principals/{}/access", person.name) })
    );
    assert_eq!(listed["affordances"].get("endAccess"), None);
    assert_eq!(listed["affordances"].get("issueResetLink"), None);
}

#[tokio::test]
async fn an_administrator_reads_what_ending_a_person_s_access_would_stop() {
    let install = install().await;
    let administrator = install.administrator().await;
    let person = install.someone().await;
    install.sign_in(&person.name, PASSWORD).await;
    install.token_of(person.id).await;
    let administers = Grant::new(person.id, Action::Administer, install.repository).unwrap();
    PostgresGrants::new(install.pool.clone())
        .give(&administers)
        .await
        .unwrap();

    let held = install.held(&administrator, &person.name).await;

    assert_eq!(held.status, StatusCode::OK, "{}", held.body);
    assert_eq!(
        held.body,
        json!({ "sessions": 2, "tokens": 1, "administeredRepositories": ["team-a/api"],
                "signsInWithAPassword": true })
    );
}

#[tokio::test]
async fn a_session_past_its_lifetime_and_a_revoked_token_are_not_counted_as_stopping() {
    let install = install().await;
    let administrator = install.administrator().await;
    let person = install.someone().await;
    let (_, token) = install.token_of(person.id).await;
    PostgresTokens::new(install.pool.clone())
        .revoke(person.id, token)
        .await
        .unwrap();
    let owner = connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    sqlx::query(
        "UPDATE session SET last_seen_at = now() - interval '9 hours' WHERE principal_id = $1",
    )
    .bind(person.id.as_uuid())
    .execute(&owner)
    .await
    .unwrap();

    let held = install.held(&administrator, &person.name).await;

    assert_eq!(
        held.body,
        json!({ "sessions": 0, "tokens": 0, "administeredRepositories": [],
                "signsInWithAPassword": true })
    );
}

#[tokio::test]
async fn only_an_install_administrator_reads_what_a_person_s_access_holds() {
    let install = install().await;
    let (someone, person) = (install.someone().await, install.someone().await);

    let refused = install.held(&someone, &person.name).await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_name_nobody_has_holds_no_access_to_read() {
    let install = install().await;
    let administrator = install.administrator().await;

    let missing = install.held(&administrator, "nobody-of-that-name").await;

    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_row_offering_to_end_access_leads_to_what_that_would_stop() {
    let install = install().await;
    let prefix = a_prefix();
    let administrator = install.administrator().await;
    let person = install.someone_named(format!("{prefix}a")).await;

    let listed = install.first_listed(&administrator, &prefix).await;

    assert_eq!(
        listed["affordances"]["heldAccess"],
        json!({ "method": "GET", "href": format!("/api/principals/{}/access", person.name) })
    );
}

#[tokio::test]
async fn the_principals_whose_access_ended_are_listed_alone() {
    let install = install().await;
    let prefix = a_prefix();
    let administrator = install.administrator().await;
    install.someone_named(format!("{prefix}a")).await;
    let ended = install.someone_named(format!("{prefix}b")).await;
    install.end(&administrator, &ended.name).await;

    let listed = install.ended_after(&administrator, &prefix).await;

    assert_eq!(listed, [ended.name]);
}

#[tokio::test]
async fn an_administrator_reads_that_a_person_signs_in_through_a_provider() {
    let install = install().await;
    let (person, administrator) = install.ended().await;
    sqlx::query(
        "INSERT INTO provider_identity (principal_id, issuer, subject)
         VALUES ($1, 'https://provider.example', $2)",
    )
    .bind(person.id.as_uuid())
    .bind(&person.name)
    .execute(&install.pool)
    .await
    .unwrap();

    let held = install.held(&administrator, &person.name).await;

    assert_eq!(held.body["signsInWithAPassword"], json!(false));
}

#[tokio::test]
async fn a_row_offering_to_restore_access_leads_to_how_the_person_signs_in() {
    let install = install().await;
    let prefix = a_prefix();
    let administrator = install.administrator().await;
    let person = install.someone_named(format!("{prefix}a")).await;
    install.end(&administrator, &person.name).await;

    let listed = install.first_listed(&administrator, &prefix).await;

    assert_eq!(
        listed["affordances"]["heldAccess"],
        json!({ "method": "GET", "href": format!("/api/principals/{}/access", person.name) })
    );
}

#[tokio::test]
async fn the_next_page_of_those_whose_access_ended_lists_them_alone_too() {
    let install = install().await;
    let prefix = a_prefix();
    let administrator = install.administrator().await;
    sqlx::query(
        "INSERT INTO principal (id, name, state)
         SELECT gen_random_uuid(), $1 || lpad(at::text, 3, '0'),
                CASE WHEN at = 101 THEN 'active' ELSE 'ended' END
         FROM generate_series(1, 102) AS at",
    )
    .bind(&prefix)
    .execute(&install.pool)
    .await
    .unwrap();
    let first = format!("/api/principals?accessEnded=true&after={prefix}");
    let first = install
        .send(Method::GET, &first, &administrator.cookie, None)
        .await;

    let next = first.body["next"]["href"].as_str().expect("a next page");
    let next = install
        .send(Method::GET, next, &administrator.cookie, None)
        .await;

    assert_eq!(
        next.body["principals"][0]["name"],
        json!(format!("{prefix}102"))
    );
}
