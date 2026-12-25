//! Tokens registry clients sign in with, and the service accounts that hold them.

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_identity::application::{
    DeclaredMember, DeclaredRepository, DeclaredServiceAccounts, DeclaredTokens, Holder,
    IdentityStoreError, LocalAuthorisation, RepositoryDirectory, appoint_install_administrator,
    bootstrap_principal, declare_repository_grants,
};
use vauban_identity::domain::{
    ClientEcosystem, Password, RegistryHost, RepositoryShape, SessionLifetime, TokenSecret,
};
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::http::{self, SessionApi, TokensApi, TrustedProxies};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresDeclaredServiceAccounts, PostgresDeclaredTokens, PostgresGrants, PostgresPrincipals,
    PostgresSessions, PostgresSignInThrottle, PostgresTokens,
};
use vauban_identity_contract::{Action, Resource};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const PASSWORD: &str = "correct horse battery staple";
const REPOSITORY: &str = "team-a/api";
const REGISTRY: &str = "https://vauban.example/";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn audit() -> PgPool {
    let url =
        std::env::var("VAUBAN_AUDIT_DATABASE_URL").unwrap_or_else(|_| AUDIT_WRITER.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The registry's declared repositories, as the composition root would answer for them.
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

fn declared(name: &str, ecosystem: ClientEcosystem, shape: RepositoryShape) -> DeclaredRepository {
    DeclaredRepository {
        id: uuid::Uuid::now_v7(),
        name: name.to_owned(),
        ecosystem,
        shape,
        members: Vec::new(),
        is_in_service: true,
    }
}

/// A virtual repository over `members`, each read on its own grants.
fn virtual_over(name: &str, members: &[&DeclaredRepository]) -> DeclaredRepository {
    DeclaredRepository {
        members: members
            .iter()
            .map(|member| DeclaredMember {
                name: member.name.clone(),
                authority: member.id,
                authority_name: member.name.clone(),
            })
            .collect(),
        ..declared(name, ClientEcosystem::Npm, RepositoryShape::Virtual)
    }
}

struct Install {
    app: Router,
    pool: PgPool,
    repositories: HashMap<String, uuid::Uuid>,
}

async fn install() -> Install {
    install_serving(Some(REGISTRY.parse().expect("a public URL"))).await
}

async fn install_serving(registry: Option<RegistryHost>) -> Install {
    install_declaring(
        registry,
        vec![declared(
            REPOSITORY,
            ClientEcosystem::Oci,
            RepositoryShape::Local,
        )],
    )
    .await
}

async fn install_declaring(
    registry: Option<RegistryHost>,
    repositories: Vec<DeclaredRepository>,
) -> Install {
    let pool = pool().await;
    let session = SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        SessionLifetime::default(),
        TrustedProxies::default(),
    );
    let tokens = TokensApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        PostgresPrincipals::new(pool.clone()),
        PostgresTokens::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAudit::new(audit().await),
        Declared(repositories.clone()),
    )
    .serving_registry(registry);
    Install {
        app: crate::as_assembled(http::router(session).merge(http::tokens_router(tokens))),
        pool,
        repositories: repositories
            .into_iter()
            .map(|declared| (declared.name, declared.id))
            .collect(),
    }
}

struct Answer {
    status: StatusCode,
    body: Value,
    text: String,
    cache_control: Option<String>,
}

impl Install {
    async fn send(&self, method: Method, path: &str, cookie: &str, body: Option<Value>) -> Answer {
        self.send_to_host(method, path, cookie, body, "localhost")
            .await
    }

    /// Sends as a client that named `host` as the one it asks.
    async fn send_to_host(
        &self,
        method: Method,
        path: &str,
        cookie: &str,
        body: Option<Value>,
        host: &str,
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, host)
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
        let cache_control = response
            .headers()
            .get(header::CACHE_CONTROL)
            .map(|value| value.to_str().unwrap().to_owned());
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        Answer {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            text: String::from_utf8_lossy(&bytes).into_owned(),
            cache_control,
        }
    }

    /// A principal of its own, signed in; answers its name and session cookie.
    async fn signed_in(&self) -> (String, String) {
        let name = format!("jordan-{}", uuid::Uuid::now_v7().simple());
        bootstrap_principal(
            &PostgresPrincipals::new(self.pool.clone()),
            &Argon2Passwords::new(1),
            &name.parse().unwrap(),
            &Password::new(PASSWORD.to_owned()),
        )
        .await
        .unwrap();
        let mut request = Request::post("/api/session")
            .header(header::CONTENT_TYPE, "application/json")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(
                json!({ "name": name, "password": PASSWORD }).to_string(),
            ))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(a_client_of_its_own()));
        let response = self.app.clone().oneshot(request).await.unwrap();
        let cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        (name, cookie)
    }

    /// Grants `name` each of `actions` on the declared repository.
    async fn grant(&self, name: &str, actions: &[Action]) {
        self.grant_on(name, REPOSITORY, actions).await;
    }

    /// Grants `name` each of `actions` on the declared repository `repository`.
    async fn grant_on(&self, name: &str, repository: &str, actions: &[Action]) {
        let holders: Vec<(Action, Holder)> = actions
            .iter()
            .map(|action| (*action, Holder::Named(name.to_owned())))
            .collect();
        declare_repository_grants(
            &PostgresGrants::new(self.pool.clone()),
            Resource::repository(self.repositories[repository]),
            &holders,
        )
        .await
        .unwrap();
    }

    async fn administrator(&self) -> String {
        self.named_administrator().await.1
    }

    /// An install administrator's name and session.
    async fn named_administrator(&self) -> (String, String) {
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

    /// A service account the administrator created; answers its name.
    async fn service_account(&self, administrator: &str) -> String {
        let name = format!("ci-{}", uuid::Uuid::now_v7().simple());
        let created = self
            .send(
                Method::POST,
                "/api/service-accounts",
                administrator,
                Some(json!({ "name": name })),
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED);
        name
    }
}

/// A unique local IPv6 /64, which the sign-in throttle counts as one client.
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

/// Each reached repository's name and actions alone.
fn repositories_and_actions(reachable: &Value) -> Value {
    reachable
        .as_array()
        .expect("a list of reached repositories")
        .iter()
        .map(
            |reached| json!({ "repository": reached["repository"], "actions": reached["actions"] }),
        )
        .collect()
}

fn token(name: &str) -> Value {
    json!({ "name": name, "expiresInDays": 90 })
}

#[tokio::test]
async fn a_minted_token_is_shown_once_and_never_listed_with_its_secret() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;

    let minted = install
        .send(Method::POST, "/api/tokens", &cookie, Some(token("laptop")))
        .await;
    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;

    assert_eq!(minted.status, StatusCode::CREATED);
    let secret = minted.body["secret"].as_str().expect("the secret, once");
    assert!(secret.len() >= 32);
    assert_eq!(listed.body["tokens"][0]["name"], "laptop");
    assert!(!listed.text.contains(secret));
}

#[tokio::test]
async fn a_token_must_expire_within_a_year() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;

    let forever = install
        .send(
            Method::POST,
            "/api/tokens",
            &cookie,
            Some(json!({ "name": "forever", "expiresInDays": 400 })),
        )
        .await;
    let unsaid = install
        .send(
            Method::POST,
            "/api/tokens",
            &cookie,
            Some(json!({ "name": "unsaid" })),
        )
        .await;

    assert_eq!(forever.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(unsaid.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_token_name_outside_the_naming_rule_is_refused_as_such() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;

    let minted = install
        .send(
            Method::POST,
            "/api/tokens",
            &cookie,
            Some(token("Dogfood laptop")),
        )
        .await;

    assert_eq!(minted.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(minted.body["type"], "urn:vauban:problem:token-name-invalid");
}

#[tokio::test]
async fn a_token_name_outside_the_rule_is_refused_in_a_sentence_for_a_person() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;

    let minted = install
        .send(
            Method::POST,
            "/api/tokens",
            &cookie,
            Some(token("Dogfood laptop")),
        )
        .await;

    assert_eq!(
        minted.body["detail"],
        "A token's name is 1 to 64 lowercase letters, digits, dots, underscores or hyphens, \
         starting with a letter or a digit."
    );
}

#[tokio::test]
async fn a_service_account_name_outside_the_rule_is_refused_in_a_sentence_for_a_person() {
    let install = install().await;
    let administrator = install.administrator().await;

    let refused = install
        .send(
            Method::POST,
            "/api/service-accounts",
            &administrator,
            Some(json!({ "name": "CI Runner" })),
        )
        .await;

    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        refused.body["detail"],
        "A name uses only lowercase letters, digits, dots, underscores and hyphens, \
         starting with a letter or a digit."
    );
}

#[tokio::test]
async fn a_token_name_is_never_used_twice_by_one_owner_even_once_revoked() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;
    let minted = install
        .send(Method::POST, "/api/tokens", &cookie, Some(token("ci")))
        .await;
    let id = minted.body["token"]["id"].as_str().unwrap();
    install
        .send(Method::DELETE, &format!("/api/tokens/{id}"), &cookie, None)
        .await;

    let again = install
        .send(Method::POST, "/api/tokens", &cookie, Some(token("ci")))
        .await;

    assert_eq!(again.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_revoked_token_stays_listed_as_revoked_and_can_no_longer_be_revoked() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;
    let minted = install
        .send(Method::POST, "/api/tokens", &cookie, Some(token("old")))
        .await;
    let id = minted.body["token"]["id"].as_str().unwrap();

    let revoked = install
        .send(Method::DELETE, &format!("/api/tokens/{id}"), &cookie, None)
        .await;
    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;

    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    let kept = &listed.body["tokens"][0];
    assert!(kept["revokedAt"].is_string());
    assert!(kept["affordances"]["revoke"].is_null());
}

#[tokio::test]
async fn a_live_token_offers_its_revocation() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;
    let minted = install
        .send(Method::POST, "/api/tokens", &cookie, Some(token("live")))
        .await;
    let id = minted.body["token"]["id"].as_str().unwrap();

    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;

    assert_eq!(
        listed.body["tokens"][0]["affordances"]["revoke"],
        json!({ "method": "DELETE", "href": format!("/api/tokens/{id}") })
    );
    assert_eq!(
        listed.body["affordances"]["mint"],
        json!({ "method": "POST", "href": "/api/tokens" })
    );
}

#[tokio::test]
async fn nobody_revokes_a_token_that_is_not_theirs() {
    let install = install().await;
    let (_, owner) = install.signed_in().await;
    let (_, other) = install.signed_in().await;
    let minted = install
        .send(Method::POST, "/api/tokens", &owner, Some(token("mine")))
        .await;
    let id = minted.body["token"]["id"].as_str().unwrap();

    let answer = install
        .send(Method::DELETE, &format!("/api/tokens/{id}"), &other, None)
        .await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_scope_names_declared_repositories_and_their_actions() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;
    let scoped = json!({
        "name": "pull-only",
        "expiresInDays": 30,
        "scope": [{ "repository": REPOSITORY, "action": "read" }]
    });

    let minted = install
        .send(Method::POST, "/api/tokens", &cookie, Some(scoped))
        .await;
    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;

    assert_eq!(minted.status, StatusCode::CREATED);
    assert_eq!(
        listed.body["tokens"][0]["scope"],
        json!([{ "repository": REPOSITORY, "action": "read" }])
    );
}

#[tokio::test]
async fn a_scope_naming_an_undeclared_repository_is_refused() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;
    let scoped = json!({
        "name": "nowhere",
        "expiresInDays": 30,
        "scope": [{ "repository": "never/declared", "action": "read" }]
    });

    let minted = install
        .send(Method::POST, "/api/tokens", &cookie, Some(scoped))
        .await;

    assert_eq!(minted.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn without_a_session_no_token_is_minted_or_listed() {
    let install = install().await;

    let minted = install
        .send(Method::POST, "/api/tokens", "", Some(token("anon")))
        .await;
    let listed = install.send(Method::GET, "/api/tokens", "", None).await;

    assert_eq!(minted.status, StatusCode::UNAUTHORIZED);
    assert_eq!(listed.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn only_an_install_administrator_creates_a_service_account() {
    let install = install().await;
    let (_, person) = install.signed_in().await;
    let administrator = install.administrator().await;
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple());

    let refused = install
        .send(
            Method::POST,
            "/api/service-accounts",
            &person,
            Some(json!({ "name": name })),
        )
        .await;
    let created = install
        .send(
            Method::POST,
            "/api/service-accounts",
            &administrator,
            Some(json!({ "name": name })),
        )
        .await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(created.status, StatusCode::CREATED);
}

#[tokio::test]
async fn what_a_new_service_account_receives_as_declared_is_audited() {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple());
    crate::newcomers::declares_a_grant_to(&install.pool, &name).await;

    let created = install
        .send(
            Method::POST,
            "/api/service-accounts",
            &administrator,
            Some(json!({ "name": name })),
        )
        .await;

    assert_eq!(created.status, StatusCode::CREATED);
    let account: uuid::Uuid = sqlx::query_scalar("SELECT id FROM principal WHERE name = $1")
        .bind(&name)
        .fetch_one(&install.pool)
        .await
        .unwrap();
    let audited: Vec<String> =
        sqlx::query_scalar("SELECT code FROM audit_record WHERE principal = $1")
            .bind(account)
            .fetch_all(&audit().await)
            .await
            .unwrap();
    assert_eq!(audited, ["declared_grants_received"]);
}

#[tokio::test]
async fn an_install_administrator_mints_a_service_account_s_token() {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple());
    install
        .send(
            Method::POST,
            "/api/service-accounts",
            &administrator,
            Some(json!({ "name": name })),
        )
        .await;

    let minted = install
        .send(
            Method::POST,
            &format!("/api/service-accounts/{name}/tokens"),
            &administrator,
            Some(token("releases")),
        )
        .await;

    assert_eq!(minted.status, StatusCode::CREATED);
    assert_eq!(minted.body["token"]["kind"], "service");
}

#[tokio::test]
async fn a_person_mints_no_token_for_a_service_account() {
    let install = install().await;
    let administrator = install.administrator().await;
    let (_, person) = install.signed_in().await;
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple());
    install
        .send(
            Method::POST,
            "/api/service-accounts",
            &administrator,
            Some(json!({ "name": name })),
        )
        .await;

    let minted = install
        .send(
            Method::POST,
            &format!("/api/service-accounts/{name}/tokens"),
            &person,
            Some(token("sneaky")),
        )
        .await;

    assert_eq!(minted.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_service_account_cannot_sign_in() {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple());
    install
        .send(
            Method::POST,
            "/api/service-accounts",
            &administrator,
            Some(json!({ "name": name })),
        )
        .await;

    let mut request = Request::post("/api/session")
        .header(header::CONTENT_TYPE, "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(
            json!({ "name": name, "password": "" }).to_string(),
        ))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(a_client_of_its_own()));
    let answer = install.app.clone().oneshot(request).await.unwrap();

    assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_s_secret_is_stored_only_as_a_hash() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;
    let minted = install
        .send(Method::POST, "/api/tokens", &cookie, Some(token("hashed")))
        .await;
    let secret = minted.body["secret"].as_str().unwrap();

    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM token
         WHERE secret_hash = convert_to($1, 'UTF8')
            OR rtrim(translate(encode(secret_hash, 'base64'), '+/', '-_'), '=') = $1",
    )
    .bind(secret)
    .fetch_one(&install.pool)
    .await
    .unwrap();

    assert_eq!(kept, 0);
}

/// What the list says of the service account `name`: its entry among those in use, if any, and
/// whether it is named out of use.
async fn listed(install: &Install, administrator: &str, name: &str) -> (Option<Value>, bool) {
    let accounts = install
        .send(Method::GET, "/api/service-accounts", administrator, None)
        .await;
    let named = |list: &str| accounts.body[list].as_array().expect("a list").clone();
    let in_use = named("serviceAccounts")
        .into_iter()
        .find(|account| account["name"] == name);
    (in_use, named("outOfUse").contains(&json!(name)))
}

/// A service account the access declaration lists; answers its name.
async fn declared_account(install: &Install) -> String {
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple());
    PostgresDeclaredServiceAccounts::new(install.pool.clone())
        .declare(&name.parse().unwrap())
        .await
        .unwrap();
    name
}

#[tokio::test]
async fn a_declared_service_account_in_use_is_listed_as_declared() {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = declared_account(&install).await;

    let (in_use, is_out_of_use) = listed(&install, &administrator, &name).await;

    assert_eq!(
        (&in_use.expect("listed")["isDeclared"], is_out_of_use),
        (&json!(true), false)
    );
}

#[tokio::test]
async fn a_declared_service_account_taken_out_of_use_is_named_apart() {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = declared_account(&install).await;
    sqlx::query("UPDATE principal SET state = 'ended' WHERE name = $1")
        .bind(&name)
        .execute(&install.pool)
        .await
        .unwrap();

    assert_eq!(listed(&install, &administrator, &name).await, (None, true));
}

/// Whether each token of the service account `name` is said to be declared, by the token's name.
async fn said_declared(install: &Install, administrator: &str, name: &str) -> Value {
    let path = format!("/api/service-accounts/{name}/tokens");
    let held = install.send(Method::GET, &path, administrator, None).await;
    held.body["tokens"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|token| {
            (
                token["name"].as_str().expect("a name").to_owned(),
                token["isDeclared"].clone(),
            )
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

#[tokio::test]
async fn the_token_a_service_account_s_secret_holds_is_listed_as_declared_until_replaced() {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = install.service_account(&administrator).await;
    let by_hand = format!("/api/service-accounts/{name}/tokens");
    install
        .send(
            Method::POST,
            &by_hand,
            &administrator,
            Some(token("by-hand")),
        )
        .await;
    let declared = PostgresDeclaredTokens::new(install.pool.clone());
    let account = name.parse().unwrap();

    declared
        .take(&account, &TokenSecret::generate().hash())
        .await
        .unwrap();
    assert_eq!(
        said_declared(&install, &administrator, &name).await,
        json!({ "by-hand": false, "declared-1": true })
    );

    declared
        .take(&account, &TokenSecret::generate().hash())
        .await
        .unwrap();
    assert_eq!(
        said_declared(&install, &administrator, &name).await,
        json!({ "by-hand": false, "declared-1": false, "declared-2": true })
    );
}

/// What is said of an account's tokens once `ended` ends the declared one, in SQL, and its Secret
/// holds another.
async fn said_declared_after(ended: &'static str) -> Value {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = install.service_account(&administrator).await;
    let account = name.parse().unwrap();
    let declared = PostgresDeclaredTokens::new(install.pool.clone());
    let former = TokenSecret::generate().hash();
    declared.take(&account, &former).await.unwrap();
    sqlx::query(ended)
        .bind(&former.0[..])
        .execute(&install.pool)
        .await
        .unwrap();

    declared
        .take(&account, &TokenSecret::generate().hash())
        .await
        .unwrap();

    said_declared(&install, &administrator, &name).await
}

#[tokio::test]
async fn a_revoked_token_is_no_longer_listed_as_declared() {
    let said =
        said_declared_after("UPDATE token SET revoked_at = now() WHERE secret_hash = $1").await;

    assert_eq!(said, json!({ "declared-1": false, "declared-2": true }));
}

#[tokio::test]
async fn an_expired_token_is_no_longer_listed_as_declared() {
    let said =
        said_declared_after("UPDATE token SET expires_at = now() WHERE secret_hash = $1").await;

    assert_eq!(said, json!({ "declared-1": false, "declared-2": true }));
}

#[tokio::test]
async fn an_install_administrator_lists_and_revokes_a_service_account_s_tokens() {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple());
    install
        .send(
            Method::POST,
            "/api/service-accounts",
            &administrator,
            Some(json!({ "name": name })),
        )
        .await;
    let tokens = format!("/api/service-accounts/{name}/tokens");
    install
        .send(
            Method::POST,
            &tokens,
            &administrator,
            Some(token("releases")),
        )
        .await;
    let listed = install
        .send(Method::GET, &tokens, &administrator, None)
        .await;
    let revoke = listed.body["tokens"][0]["affordances"]["revoke"]["href"]
        .as_str()
        .expect("a live service token offers its revocation")
        .to_owned();

    let revoked = install
        .send(Method::DELETE, &revoke, &administrator, None)
        .await;
    let after = install
        .send(Method::GET, &tokens, &administrator, None)
        .await;

    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert!(after.body["tokens"][0]["revokedAt"].is_string());
}

#[tokio::test]
async fn the_tokens_name_the_registry_a_client_logs_in_to() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;

    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;

    assert_eq!(listed.body["registry"], "vauban.example");
}

#[tokio::test]
async fn without_a_public_url_the_tokens_name_no_registry() {
    let install = install_serving(None).await;
    let (_, cookie) = install.signed_in().await;

    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;

    assert_eq!(listed.body["registry"], Value::Null);
}

#[tokio::test]
async fn the_tokens_list_the_repositories_the_caller_may_read_and_write() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.grant(&name, &[Action::Read, Action::Write]).await;

    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;

    assert_eq!(
        repositories_and_actions(&listed.body["reachable"]),
        json!([{ "repository": REPOSITORY, "actions": ["read", "write"] }])
    );
}

#[tokio::test]
async fn a_repository_the_caller_holds_no_grant_on_is_not_reachable() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;

    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;

    assert_eq!(listed.body["reachable"], json!([]));
}

#[tokio::test]
async fn the_reach_a_token_would_have_follows_the_scope_it_names() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.grant(&name, &[Action::Read, Action::Write]).await;
    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;
    let offered = listed.body["affordances"]["previewReach"]["href"]
        .as_str()
        .expect("the tokens offer a preview of a token's reach");

    let previewed = install
        .send(
            Method::POST,
            offered,
            &cookie,
            Some(json!({ "scope": [{ "repository": REPOSITORY, "action": "read" }] })),
        )
        .await;

    assert_eq!(previewed.status, StatusCode::OK);
    assert_eq!(
        repositories_and_actions(&previewed.body["reachable"]),
        json!([{ "repository": REPOSITORY, "actions": ["read"] }])
    );
}

#[tokio::test]
async fn without_a_scope_a_token_would_reach_all_its_owner_reaches() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.grant(&name, &[Action::Read, Action::Write]).await;
    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;
    let offered = listed.body["affordances"]["previewReach"]["href"]
        .as_str()
        .expect("the tokens offer a preview of a token's reach");

    let previewed = install
        .send(Method::POST, offered, &cookie, Some(json!({})))
        .await;

    assert_eq!(
        repositories_and_actions(&previewed.body["reachable"]),
        json!([{ "repository": REPOSITORY, "actions": ["read", "write"] }])
    );
}

#[tokio::test]
async fn a_token_would_reach_nothing_its_owner_cannot_reach() {
    let install = install().await;
    let (name, cookie) = install.signed_in().await;
    install.grant(&name, &[Action::Read]).await;
    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;
    let offered = listed.body["affordances"]["previewReach"]["href"]
        .as_str()
        .expect("the tokens offer a preview of a token's reach");

    let previewed = install
        .send(
            Method::POST,
            offered,
            &cookie,
            Some(json!({ "scope": [{ "repository": REPOSITORY, "action": "write" }] })),
        )
        .await;

    assert_eq!(previewed.body["reachable"], json!([]));
}

/// A person granted reading on each of `repositories` in an install declaring `declared`; answers
/// the install and the person's session cookie.
async fn reading(declared: Vec<DeclaredRepository>, repositories: &[&str]) -> (Install, String) {
    let install = install_declaring(Some(REGISTRY.parse().expect("a public URL")), declared).await;
    let (name, cookie) = install.signed_in().await;
    for repository in repositories {
        install.grant_on(&name, repository, &[Action::Read]).await;
    }
    (install, cookie)
}

/// Signed in with read and write on `declared` alone.
async fn writing(declared: DeclaredRepository) -> (Install, String) {
    let name = declared.name.clone();
    let install = install_declaring(
        Some(REGISTRY.parse().expect("a public URL")),
        vec![declared],
    )
    .await;
    let (principal, cookie) = install.signed_in().await;
    install
        .grant_on(&principal, &name, &[Action::Read, Action::Write])
        .await;
    (install, cookie)
}

async fn reached(install: &Install, cookie: &str) -> Value {
    install
        .send(Method::GET, "/api/tokens", cookie, None)
        .await
        .body["reachable"][0]
        .clone()
}

#[tokio::test]
async fn a_reached_npm_repository_names_its_ecosystem_kind_and_the_address_its_client_is_pointed_at()
 {
    let (install, cookie) = reading(
        vec![declared(
            "npm-team",
            ClientEcosystem::Npm,
            RepositoryShape::Local,
        )],
        &["npm-team"],
    )
    .await;

    let reached = reached(&install, &cookie).await;

    assert_eq!(
        (
            &reached["ecosystem"],
            &reached["kind"],
            &reached["clientUrl"]
        ),
        (
            &json!("npm"),
            &json!("local"),
            &json!("https://vauban.example/npm/npm-team/")
        )
    );
}

#[tokio::test]
async fn a_virtual_repository_no_longer_declared_is_not_reachable() {
    let kept = declared("npm-team", ClientEcosystem::Npm, RepositoryShape::Local);
    let retired = DeclaredRepository {
        is_in_service: false,
        ..virtual_over("npm", &[&kept])
    };
    let (install, cookie) = reading(vec![kept, retired], &["npm-team", "npm"]).await;

    let reachable = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await
        .body["reachable"]
        .clone();

    assert_eq!(
        repositories_and_actions(&reachable),
        json!([{ "repository": "npm-team", "actions": ["read"] }])
    );
}

#[tokio::test]
async fn a_local_repository_the_token_may_write_to_can_be_published_to() {
    let (install, cookie) = writing(declared(
        "npm-team",
        ClientEcosystem::Npm,
        RepositoryShape::Local,
    ))
    .await;

    assert_eq!(reached(&install, &cookie).await["canPublish"], json!(true));
}

#[tokio::test]
async fn a_local_repository_no_longer_declared_can_not_be_published_to() {
    let (install, cookie) = writing(DeclaredRepository {
        is_in_service: false,
        ..declared("npm-team", ClientEcosystem::Npm, RepositoryShape::Local)
    })
    .await;

    assert_eq!(reached(&install, &cookie).await["canPublish"], json!(false));
}

#[tokio::test]
async fn a_repository_the_token_may_only_read_can_not_be_published_to() {
    let (install, cookie) = reading(
        vec![declared(
            "npm-team",
            ClientEcosystem::Npm,
            RepositoryShape::Local,
        )],
        &["npm-team"],
    )
    .await;

    assert_eq!(reached(&install, &cookie).await["canPublish"], json!(false));
}

#[tokio::test]
async fn a_repository_the_token_may_write_to_but_not_read_can_not_be_published_to() {
    let install = install_declaring(
        Some(REGISTRY.parse().expect("a public URL")),
        vec![declared(
            "npm-team",
            ClientEcosystem::Npm,
            RepositoryShape::Local,
        )],
    )
    .await;
    let (principal, cookie) = install.signed_in().await;
    install
        .grant_on(&principal, "npm-team", &[Action::Write])
        .await;

    assert_eq!(reached(&install, &cookie).await["canPublish"], json!(false));
}

#[tokio::test]
async fn a_virtual_repository_can_not_be_published_to() {
    let member = declared("npm-team", ClientEcosystem::Npm, RepositoryShape::Local);
    let (install, cookie) = writing(virtual_over("npm", &[&member])).await;

    assert_eq!(reached(&install, &cookie).await["canPublish"], json!(false));
}

#[tokio::test]
async fn a_maven_client_is_pointed_at_its_repository_without_a_trailing_slash() {
    let (install, cookie) = reading(
        vec![declared(
            "central",
            ClientEcosystem::Maven,
            RepositoryShape::Remote,
        )],
        &["central"],
    )
    .await;

    assert_eq!(
        reached(&install, &cookie).await["clientUrl"],
        "https://vauban.example/maven/central"
    );
}

#[tokio::test]
async fn an_oci_repository_names_no_client_address_beside_the_registry() {
    let (install, cookie) = reading(
        vec![declared(
            "team/app",
            ClientEcosystem::Oci,
            RepositoryShape::Local,
        )],
        &["team/app"],
    )
    .await;

    assert_eq!(reached(&install, &cookie).await["clientUrl"], Value::Null);
}

#[tokio::test]
async fn without_a_public_url_no_client_address_is_named() {
    let install = install_declaring(
        None,
        vec![declared(
            "npm-team",
            ClientEcosystem::Npm,
            RepositoryShape::Local,
        )],
    )
    .await;
    let (name, cookie) = install.signed_in().await;
    install.grant_on(&name, "npm-team", &[Action::Read]).await;

    assert_eq!(reached(&install, &cookie).await["clientUrl"], Value::Null);
}

#[tokio::test]
async fn a_client_address_follows_the_public_url_whatever_host_the_request_names() {
    let (install, cookie) = reading(
        vec![declared(
            "npm-team",
            ClientEcosystem::Npm,
            RepositoryShape::Local,
        )],
        &["npm-team"],
    )
    .await;

    let listed = install
        .send_to_host(
            Method::GET,
            "/api/tokens",
            &cookie,
            None,
            "attacker.example",
        )
        .await;

    assert_eq!(
        listed.body["reachable"][0]["clientUrl"],
        "https://vauban.example/npm/npm-team/"
    );
}

#[tokio::test]
async fn a_virtual_repository_counts_the_members_its_reader_may_not_read_and_never_names_them() {
    let shared = declared("npm-shared", ClientEcosystem::Npm, RepositoryShape::Local);
    let secret = declared("npm-secret", ClientEcosystem::Npm, RepositoryShape::Local);
    let all = virtual_over("npm-all", &[&shared, &secret]);
    let (install, cookie) = reading(vec![all, shared, secret], &["npm-all", "npm-shared"]).await;

    let listed = install
        .send(Method::GET, "/api/tokens", &cookie, None)
        .await;

    let all = &listed.body["reachable"][0];
    assert_eq!(
        (
            &all["repository"],
            &all["unreachedMembers"],
            &all["withheldMembers"]
        ),
        (&json!("npm-all"), &json!([]), &json!(1))
    );
    assert!(!listed.text.contains("npm-secret"), "{}", listed.text);
}

#[tokio::test]
async fn a_token_scoped_to_a_virtual_repository_alone_names_the_members_it_would_not_read() {
    let team = declared("npm-team", ClientEcosystem::Npm, RepositoryShape::Local);
    let all = virtual_over("npm-all", &[&team]);
    let (install, cookie) = reading(vec![all, team], &["npm-all", "npm-team"]).await;

    let previewed = install
        .send(
            Method::POST,
            "/api/tokens/reach",
            &cookie,
            Some(json!({ "scope": [{ "repository": "npm-all", "action": "read" }] })),
        )
        .await;

    assert_eq!(
        previewed.body["reachable"][0]["unreachedMembers"],
        json!(["npm-team"])
    );
}

#[tokio::test]
async fn a_member_is_read_on_the_grants_of_the_repository_it_is_declared_under() {
    let team = declared("npm-team", ClientEcosystem::Npm, RepositoryShape::Local);
    let mut all = virtual_over("npm-all", &[&team]);
    all.members[0].name = "npm-team/mirror".to_owned();
    let (install, cookie) = reading(vec![all, team], &["npm-all", "npm-team"]).await;

    let previewed = install
        .send(
            Method::POST,
            "/api/tokens/reach",
            &cookie,
            Some(json!({ "scope": [
                { "repository": "npm-all", "action": "read" },
                { "repository": "npm-team", "action": "read" }
            ] })),
        )
        .await;

    let all = &previewed.body["reachable"][0];
    assert_eq!(
        (&all["unreachedMembers"], &all["withheldMembers"]),
        (&json!([]), &json!(0))
    );
}

#[tokio::test]
async fn a_repository_that_is_not_virtual_names_no_members() {
    let (install, cookie) = reading(
        vec![declared(
            "npm-team",
            ClientEcosystem::Npm,
            RepositoryShape::Local,
        )],
        &["npm-team"],
    )
    .await;

    let reached = reached(&install, &cookie).await;

    assert!(
        reached.get("unreachedMembers").is_none() && reached.get("withheldMembers").is_none(),
        "{reached}"
    );
}

#[tokio::test]
async fn each_service_account_listed_leads_to_its_tokens() {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = install.service_account(&administrator).await;

    let listed = install
        .send(Method::GET, "/api/service-accounts", &administrator, None)
        .await;

    let tokens = json!({ "method": "GET", "href": format!("/api/service-accounts/{name}/tokens") });
    let accounts = listed.body["serviceAccounts"].as_array().unwrap();
    assert!(
        accounts
            .iter()
            .any(|account| account["name"] == name && account["affordances"]["tokens"] == tokens),
        "{}",
        listed.body
    );
}

#[tokio::test]
async fn a_service_account_s_tokens_list_the_repositories_it_may_read_and_write() {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = install.service_account(&administrator).await;
    install.grant(&name, &[Action::Read, Action::Write]).await;

    let listed = install
        .send(
            Method::GET,
            &format!("/api/service-accounts/{name}/tokens"),
            &administrator,
            None,
        )
        .await;

    assert_eq!(
        repositories_and_actions(&listed.body["reachable"]),
        json!([{ "repository": REPOSITORY, "actions": ["read", "write"] }])
    );
}

#[tokio::test]
async fn a_service_account_granted_nothing_reaches_nothing_whatever_its_administrator_reaches() {
    let install = install().await;
    let (administrator_name, administrator) = install.named_administrator().await;
    install.grant(&administrator_name, &[Action::Read]).await;
    let name = install.service_account(&administrator).await;

    let listed = install
        .send(
            Method::GET,
            &format!("/api/service-accounts/{name}/tokens"),
            &administrator,
            None,
        )
        .await;

    assert_eq!(listed.body["reachable"], json!([]));
}

#[tokio::test]
async fn a_minted_token_is_answered_never_to_be_stored() {
    let install = install().await;
    let (_, cookie) = install.signed_in().await;

    let minted = install
        .send(Method::POST, "/api/tokens", &cookie, Some(token("laptop")))
        .await;

    assert_eq!(minted.cache_control.as_deref(), Some("no-store"));
}

#[tokio::test]
async fn a_service_account_s_minted_token_is_answered_never_to_be_stored() {
    let install = install().await;
    let administrator = install.administrator().await;
    let name = format!("ci-{}", uuid::Uuid::now_v7().simple());
    install
        .send(
            Method::POST,
            "/api/service-accounts",
            &administrator,
            Some(json!({ "name": name })),
        )
        .await;

    let minted = install
        .send(
            Method::POST,
            &format!("/api/service-accounts/{name}/tokens"),
            &administrator,
            Some(token("releases")),
        )
        .await;

    assert_eq!(minted.cache_control.as_deref(), Some("no-store"));
}
