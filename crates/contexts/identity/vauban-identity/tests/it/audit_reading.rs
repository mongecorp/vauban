//! Reading the audit record: newest first, filtered, every reference named as it is named now,
//! and exported as it stands.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_identity::application::LocalAuthorisation;
use vauban_identity::application::{
    DeclaredRepository, IdentityStoreError, RepositoryDirectory, Tokens,
    appoint_install_administrator, bootstrap_principal,
};
use vauban_identity::domain::{
    ClientEcosystem, Password, RepositoryShape, SessionLifetime, TokenKind, TokenScope,
    TokenSecret, TokenTerms,
};
use vauban_identity::infrastructure::audit::{PostgresAudit, PostgresAuditRecords};
use vauban_identity::infrastructure::http::{self, AuditApi, SessionApi, TrustedProxies};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresAuditNames, PostgresGrants, PostgresPrincipals, PostgresSessions,
    PostgresSignInThrottle, PostgresTokens,
};
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Decision, PrincipalId, Resource,
};
use vauban_storage::contract::Digest;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const PASSWORD: &str = "correct horse battery staple";

/// The repositories a test declared, by id.
#[derive(Clone, Default)]
struct Declared(HashMap<uuid::Uuid, String>);

impl RepositoryDirectory for Declared {
    async fn id_of(&self, name: &str) -> Result<Option<uuid::Uuid>, IdentityStoreError> {
        Ok(self
            .0
            .iter()
            .find(|(_, held)| *held == name)
            .map(|(id, _)| *id))
    }

    async fn name_of(&self, id: uuid::Uuid) -> Result<Option<String>, IdentityStoreError> {
        Ok(self.0.get(&id).cloned())
    }

    async fn declared(&self) -> Result<Vec<DeclaredRepository>, IdentityStoreError> {
        Ok(self
            .0
            .iter()
            .map(|(id, name)| DeclaredRepository {
                id: *id,
                name: name.clone(),
                ecosystem: ClientEcosystem::Oci,
                shape: RepositoryShape::Local,
                members: Vec::new(),
                is_in_service: true,
            })
            .collect())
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
}

struct Answer {
    status: StatusCode,
    body: Value,
    text: String,
    content_type: Option<String>,
}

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

fn a_name(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::now_v7().simple())
}

fn digest() -> Digest {
    format!("sha256:{}", "ef".repeat(32)).parse().unwrap()
}

async fn install(declared: Declared) -> Install {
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
    let reading = AuditApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        PostgresAuditRecords::new(audit.clone()),
        PostgresAuditNames::new(pool.clone()),
        declared,
    );
    Install {
        app: crate::as_assembled(http::router(session).merge(http::audit_router(reading))),
        pool,
        audit,
    }
}

impl Install {
    async fn get(&self, path: &str, cookie: &str) -> Answer {
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::HOST, "vauban.example")
            .header(header::COOKIE, cookie)
            .header("sec-fetch-site", "same-origin")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(a_client_of_its_own()));
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|value| value.to_str().unwrap().to_owned());
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        Answer {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            text: String::from_utf8_lossy(&bytes).into_owned(),
            content_type,
        }
    }

    /// A principal of its own; answers its name and id.
    async fn principal(&self, prefix: &str) -> (String, PrincipalId) {
        let name = a_name(prefix);
        let principals = PostgresPrincipals::new(self.pool.clone());
        bootstrap_principal(
            &principals,
            &Argon2Passwords::new(1),
            &name.parse().unwrap(),
            &Password::new(PASSWORD.to_owned()),
        )
        .await
        .unwrap();
        let id = sqlx::query_scalar("SELECT id FROM principal WHERE name = $1")
            .bind(&name)
            .fetch_one(&self.pool)
            .await
            .unwrap();
        (name, PrincipalId::from_uuid(id))
    }

    /// The principal named exactly `name`, created the first time it is asked for.
    async fn principal_named(&self, name: &str) -> PrincipalId {
        let held: Option<uuid::Uuid> =
            sqlx::query_scalar("SELECT id FROM principal WHERE name = $1")
                .bind(name)
                .fetch_optional(&self.pool)
                .await
                .unwrap();
        if let Some(id) = held {
            return PrincipalId::from_uuid(id);
        }
        bootstrap_principal(
            &PostgresPrincipals::new(self.pool.clone()),
            &Argon2Passwords::new(1),
            &name.parse().unwrap(),
            &Password::new(PASSWORD.to_owned()),
        )
        .await
        .unwrap();
        Box::pin(self.principal_named(name)).await
    }

    /// The session cookie of a principal of its own, signed in.
    async fn signed_in(&self) -> (String, String) {
        let (name, _) = self.principal("jordan").await;
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/api/session")
            .header(header::HOST, "vauban.example")
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/json")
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

    /// The session cookie of an install administrator of its own.
    async fn administrator(&self) -> String {
        let (name, cookie) = self.signed_in().await;
        appoint_install_administrator(
            &PostgresPrincipals::new(self.pool.clone()),
            &PostgresGrants::new(self.pool.clone()),
            &name.parse().unwrap(),
        )
        .await
        .unwrap();
        cookie
    }

    /// Records one event by `actor` on `resource`, through `token` when it names one.
    async fn record(
        &self,
        actor: PrincipalId,
        action: Action,
        resource: Resource,
        token: Option<uuid::Uuid>,
    ) {
        PostgresAudit::new(self.audit.clone())
            .record(
                &Decision::permitted(actor, action, resource),
                AuditEvent {
                    code: AuditCode::ManifestDeleted,
                    artefact: Some(digest()),
                    principal: None,
                    waiver: None,
                    token,
                    package: None,
                    tag: None,
                    version: None,
                },
            )
            .await
            .unwrap();
    }

    /// Records `actor` pointing `@acme/left-pad`'s `next` tag in `repository`.
    async fn tag_set(&self, actor: PrincipalId, repository: uuid::Uuid) {
        PostgresAudit::new(self.audit.clone())
            .record(
                &Decision::permitted(actor, Action::Write, Resource::repository(repository)),
                AuditEvent {
                    code: AuditCode::PackageTagSet,
                    artefact: Some(digest()),
                    principal: None,
                    waiver: None,
                    token: None,
                    package: Some("@acme/left-pad".to_owned()),
                    tag: Some("next".to_owned()),
                    version: None,
                },
            )
            .await
            .unwrap();
    }

    /// Records `actor` deprecating `@acme/left-pad` at `1.0.0` in `repository`.
    async fn deprecated(&self, actor: PrincipalId, repository: uuid::Uuid) {
        PostgresAudit::new(self.audit.clone())
            .record(
                &Decision::permitted(actor, Action::Write, Resource::repository(repository)),
                AuditEvent {
                    code: AuditCode::PackageDeprecated,
                    artefact: Some(digest()),
                    principal: None,
                    waiver: None,
                    token: None,
                    package: Some("@acme/left-pad".to_owned()),
                    tag: None,
                    version: Some("1.0.0".to_owned()),
                },
            )
            .await
            .unwrap();
    }

    async fn denied(&self, actor: PrincipalId) {
        PostgresAudit::new(self.audit.clone())
            .record(
                &Decision::denied(actor, Action::Write, Resource::install()),
                AuditEvent {
                    code: AuditCode::TagMoveRefused,
                    artefact: None,
                    principal: None,
                    waiver: None,
                    token: None,
                    package: None,
                    tag: None,
                    version: None,
                },
            )
            .await
            .unwrap();
    }

    /// A token `owner` holds, revoked; answers its id and name.
    async fn revoked_token(&self, owner: PrincipalId) -> (uuid::Uuid, String) {
        let name = a_name("pipeline");
        let tokens = PostgresTokens::new(self.pool.clone());
        let terms = TokenTerms::new(
            owner,
            name.parse().unwrap(),
            TokenKind::Personal,
            TokenScope::Everything,
            Duration::from_secs(24 * 60 * 60),
        )
        .unwrap();
        let held = tokens
            .mint(&terms, &TokenSecret::generate().hash())
            .await
            .unwrap()
            .unwrap();
        tokens.revoke(owner, held.id).await.unwrap();
        (held.id, name)
    }
}

fn records(answer: &Answer) -> &Vec<Value> {
    answer.body["records"]
        .as_array()
        .expect("a page of records")
}

#[tokio::test]
async fn the_record_is_refused_without_a_session() {
    let install = install(Declared::default()).await;

    let answer = install.get("/api/audit", "").await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_record_is_refused_to_whoever_does_not_administer_the_install() {
    let install = install(Declared::default()).await;
    let (_, cookie) = install.signed_in().await;

    let answer = install.get("/api/audit", &cookie).await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_administrator_reads_an_actor_s_records_newest_first() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install
        .record(actor, Action::Read, Resource::install(), None)
        .await;
    install
        .record(actor, Action::Write, Resource::install(), None)
        .await;

    let answer = install
        .get(&format!("/api/audit?actor={name}"), &cookie)
        .await;

    let actions: Vec<_> = records(&answer)
        .iter()
        .map(|record| record["action"].clone())
        .collect();
    assert_eq!(actions, [json!("write"), json!("read")]);
}

#[tokio::test]
async fn a_record_names_its_actor_and_authority() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install
        .record(actor, Action::Write, Resource::install(), None)
        .await;

    let answer = install
        .get(&format!("/api/audit?actor={name}"), &cookie)
        .await;

    let record = &records(&answer)[0];
    assert_eq!(record["actor"]["name"], json!(name));
    assert_eq!(record["authority"]["name"], json!(name));
}

#[tokio::test]
async fn a_record_of_what_vauban_did_by_itself_names_vauban() {
    let repository = uuid::Uuid::now_v7();
    let repository_name = a_name("releases");
    let install = install(Declared(HashMap::from([(
        repository,
        repository_name.clone(),
    )])))
    .await;
    let cookie = install.administrator().await;
    install.tag_set(PrincipalId::SYSTEM, repository).await;

    let answer = install
        .get(&format!("/api/audit?target={repository_name}"), &cookie)
        .await;

    let record = &records(&answer)[0];
    assert_eq!(record["actor"]["name"], json!("Vauban (system)"));
    assert_eq!(record["authority"]["name"], json!("Vauban (system)"));
}

#[tokio::test]
async fn a_person_named_vauban_reads_apart_from_vauban_itself() {
    let repository = uuid::Uuid::now_v7();
    let repository_name = a_name("releases");
    let install = install(Declared(HashMap::from([(
        repository,
        repository_name.clone(),
    )])))
    .await;
    let cookie = install.administrator().await;
    let person = install.principal_named("vauban").await;
    install.tag_set(PrincipalId::SYSTEM, repository).await;
    install.tag_set(person, repository).await;

    let answer = install
        .get(&format!("/api/audit?target={repository_name}"), &cookie)
        .await;

    let actors: Vec<_> = records(&answer)
        .iter()
        .map(|record| record["actor"]["name"].clone())
        .collect();
    assert_eq!(actors, [json!("vauban"), json!("Vauban (system)")]);
}

#[tokio::test]
async fn a_record_of_a_person_since_removed_names_no_one() {
    let repository = uuid::Uuid::now_v7();
    let repository_name = a_name("releases");
    let install = install(Declared(HashMap::from([(
        repository,
        repository_name.clone(),
    )])))
    .await;
    let cookie = install.administrator().await;
    let removed = PrincipalId::from_uuid(uuid::Uuid::now_v7());
    install.tag_set(removed, repository).await;

    let answer = install
        .get(&format!("/api/audit?target={repository_name}"), &cookie)
        .await;

    assert_eq!(records(&answer)[0]["actor"]["name"], Value::Null);
}

#[tokio::test]
async fn filters_by_vauban_as_who_acted() {
    let repository = uuid::Uuid::now_v7();
    let repository_name = a_name("releases");
    let install = install(Declared(HashMap::from([(
        repository,
        repository_name.clone(),
    )])))
    .await;
    let cookie = install.administrator().await;
    let (_, person) = install.principal("sam").await;
    install.tag_set(PrincipalId::SYSTEM, repository).await;
    install.tag_set(person, repository).await;

    let answer = install
        .get(
            &format!("/api/audit?actor=Vauban%20(system)&target={repository_name}"),
            &cookie,
        )
        .await;

    let actors: Vec<_> = records(&answer)
        .iter()
        .map(|record| record["actor"]["name"].clone())
        .collect();
    assert_eq!(actors, [json!("Vauban (system)")]);
}

#[tokio::test]
async fn the_export_names_vauban_as_who_acted() {
    let repository = uuid::Uuid::now_v7();
    let repository_name = a_name("releases");
    let install = install(Declared(HashMap::from([(
        repository,
        repository_name.clone(),
    )])))
    .await;
    let cookie = install.administrator().await;
    install.tag_set(PrincipalId::SYSTEM, repository).await;

    let answer = install
        .get(
            &format!("/api/audit/export?target={repository_name}"),
            &cookie,
        )
        .await;

    assert!(
        answer
            .text
            .lines()
            .nth(1)
            .unwrap()
            .contains(",Vauban (system),")
    );
}

#[tokio::test]
async fn a_record_names_the_token_it_was_taken_through_once_that_token_is_revoked() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    let (token, token_name) = install.revoked_token(actor).await;
    install
        .record(actor, Action::Write, Resource::install(), Some(token))
        .await;

    let answer = install
        .get(&format!("/api/audit?actor={name}"), &cookie)
        .await;

    assert_eq!(records(&answer)[0]["token"]["name"], json!(token_name));
}

#[tokio::test]
async fn a_record_names_its_repository() {
    let repository = uuid::Uuid::now_v7();
    let repository_name = a_name("releases");
    let install = install(Declared(HashMap::from([(
        repository,
        repository_name.clone(),
    )])))
    .await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install
        .record(actor, Action::Write, Resource::repository(repository), None)
        .await;

    let answer = install
        .get(&format!("/api/audit?actor={name}"), &cookie)
        .await;

    assert_eq!(
        records(&answer)[0]["repository"]["name"],
        json!(repository_name)
    );
}

#[tokio::test]
async fn a_record_names_the_package_and_the_tag_it_is_about() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install.tag_set(actor, uuid::Uuid::now_v7()).await;

    let answer = install
        .get(&format!("/api/audit?actor={name}"), &cookie)
        .await;

    assert_eq!(
        (&records(&answer)[0]["package"], &records(&answer)[0]["tag"]),
        (&json!("@acme/left-pad"), &json!("next"))
    );
}

#[tokio::test]
async fn a_record_names_the_version_it_is_about() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install.deprecated(actor, uuid::Uuid::now_v7()).await;

    let answer = install
        .get(&format!("/api/audit?actor={name}"), &cookie)
        .await;

    assert_eq!(
        (
            &records(&answer)[0]["package"],
            &records(&answer)[0]["version"]
        ),
        (&json!("@acme/left-pad"), &json!("1.0.0"))
    );
}

#[tokio::test]
async fn a_record_about_no_package_names_neither_package_nor_tag() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install
        .record(actor, Action::Write, Resource::install(), None)
        .await;

    let answer = install
        .get(&format!("/api/audit?actor={name}"), &cookie)
        .await;

    assert_eq!(
        (
            records(&answer)[0].get("package"),
            records(&answer)[0].get("tag")
        ),
        (None, None)
    );
}

#[tokio::test]
async fn filters_by_outcome() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install
        .record(actor, Action::Write, Resource::install(), None)
        .await;
    install.denied(actor).await;

    let answer = install
        .get(&format!("/api/audit?actor={name}&outcome=denied"), &cookie)
        .await;

    let events: Vec<_> = records(&answer)
        .iter()
        .map(|record| record["event"].clone())
        .collect();
    assert_eq!(events, [json!("tag_move_refused")]);
}

#[tokio::test]
async fn filters_by_action() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install
        .record(actor, Action::Read, Resource::install(), None)
        .await;
    install
        .record(actor, Action::Write, Resource::install(), None)
        .await;

    let answer = install
        .get(&format!("/api/audit?actor={name}&action=read"), &cookie)
        .await;

    assert_eq!(records(&answer).len(), 1);
}

#[tokio::test]
async fn filters_by_a_target_named_as_its_repository() {
    let (repository, other) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
    let repository_name = a_name("releases");
    let install = install(Declared(HashMap::from([
        (repository, repository_name.clone()),
        (other, a_name("quarantine")),
    ])))
    .await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install
        .record(actor, Action::Write, Resource::repository(repository), None)
        .await;
    install
        .record(actor, Action::Write, Resource::repository(other), None)
        .await;

    let answer = install
        .get(
            &format!("/api/audit?actor={name}&target={repository_name}"),
            &cookie,
        )
        .await;

    assert_eq!(records(&answer).len(), 1);
}

#[tokio::test]
async fn an_actor_no_principal_is_named_after_has_no_records() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;

    let answer = install
        .get(&format!("/api/audit?actor={}", a_name("nobody")), &cookie)
        .await;

    assert_eq!(records(&answer).len(), 0);
}

#[tokio::test]
async fn filters_by_when_it_was_recorded() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install
        .record(actor, Action::Write, Resource::install(), None)
        .await;

    let answer = install
        .get(
            &format!("/api/audit?actor={name}&to=2001-01-01T00:00:00Z"),
            &cookie,
        )
        .await;

    assert_eq!(records(&answer).len(), 0);
}

#[tokio::test]
async fn a_full_page_names_the_next_which_continues_where_it_left_off() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    for _ in 0..51 {
        install
            .record(actor, Action::Write, Resource::install(), None)
            .await;
    }

    let first = install
        .get(&format!("/api/audit?actor={name}"), &cookie)
        .await;
    let next = first.body["next"]["href"].as_str().unwrap();
    let second = install.get(next, &cookie).await;

    assert_eq!(records(&first).len(), 50);
    assert_eq!(records(&second).len(), 1);
}

#[tokio::test]
async fn the_last_page_names_no_next() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install
        .record(actor, Action::Write, Resource::install(), None)
        .await;

    let answer = install
        .get(&format!("/api/audit?actor={name}"), &cookie)
        .await;

    assert_eq!(answer.body.get("next"), None);
}

#[tokio::test]
async fn the_export_carries_the_filters_the_view_was_read_with() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, _) = install.principal("sam").await;

    let answer = install
        .get(&format!("/api/audit?actor={name}&outcome=denied"), &cookie)
        .await;

    assert_eq!(
        answer.body["export"]["href"],
        json!(format!("/api/audit/export?actor={name}&outcome=denied"))
    );
}

#[tokio::test]
async fn the_export_answers_every_filtered_record_as_csv_named_as_on_screen() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    let (token, token_name) = install.revoked_token(actor).await;
    for _ in 0..51 {
        install
            .record(actor, Action::Write, Resource::install(), Some(token))
            .await;
    }

    let answer = install
        .get(&format!("/api/audit/export?actor={name}"), &cookie)
        .await;

    let lines: Vec<_> = answer.text.lines().collect();
    assert_eq!(
        answer.content_type.as_deref(),
        Some("text/csv; charset=utf-8")
    );
    assert_eq!(lines.len(), 52);
    assert!(lines[1].contains(&format!(
        ",{name},{token_name},{name},write,manifest_deleted,"
    )));
}

#[tokio::test]
async fn the_export_names_the_package_and_the_tag_a_record_is_about_last() {
    let install = install(Declared::default()).await;
    let cookie = install.administrator().await;
    let (name, actor) = install.principal("sam").await;
    install.tag_set(actor, uuid::Uuid::now_v7()).await;

    let answer = install
        .get(&format!("/api/audit/export?actor={name}"), &cookie)
        .await;

    let lines: Vec<_> = answer.text.lines().collect();
    assert_eq!(
        (
            lines[0].ends_with(",delegation,package,tag,version"),
            lines[1].ends_with(",@acme/left-pad,next,")
        ),
        (true, true)
    );
}

#[tokio::test]
async fn the_export_is_refused_to_whoever_does_not_administer_the_install() {
    let install = install(Declared::default()).await;
    let (_, cookie) = install.signed_in().await;

    let answer = install.get("/api/audit/export", &cookie).await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}
