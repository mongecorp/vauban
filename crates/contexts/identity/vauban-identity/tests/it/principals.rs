//! `/api/principals`: the install's principals, by name, for an administrator to act on
//!.

use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use vauban_identity::application::{
    Invitations, LocalAuthorisation, Principals, appoint_install_administrator, bootstrap_principal,
};
use vauban_identity::domain::{InvitationSecret, Password, SessionLifetime};
use vauban_identity::infrastructure::http::{self, PrincipalsApi, SessionApi, TrustedProxies};
use vauban_identity::infrastructure::passwords::Argon2Passwords;
use vauban_identity::infrastructure::postgres::{
    PostgresGrants, PostgresInvitations, PostgresPrincipals, PostgresSessions,
    PostgresSignInThrottle,
};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const PASSWORD: &str = "correct horse battery staple";
const PAGE: usize = 100;

struct Install {
    app: Router,
    pool: PgPool,
}

struct Answer {
    status: StatusCode,
    body: Value,
}

async fn install() -> Install {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    let session = SessionApi::new(
        PostgresPrincipals::new(pool.clone()),
        PostgresSessions::new(pool.clone()),
        Argon2Passwords::new(4),
        PostgresSignInThrottle::new(pool.clone()),
        SessionLifetime::default(),
        TrustedProxies::default(),
    );
    let principals = PrincipalsApi::new(
        PostgresSessions::new(pool.clone()),
        SessionLifetime::default(),
        PostgresPrincipals::new(pool.clone()),
        LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
    );
    Install {
        app: crate::as_assembled(http::router(session).merge(http::principals_router(principals))),
        pool,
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

/// A prefix no other test's names share, so a page can start just before it.
fn a_prefix() -> String {
    format!("principals-{}-", uuid::Uuid::now_v7().simple())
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
        let mut body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if let Some(cookie) = cookie {
            body["cookie"] = json!(cookie);
        }
        Answer { status, body }
    }

    /// A person named `name`, signed in; answers its session cookie.
    async fn signed_in_as(&self, name: &str) -> String {
        bootstrap_principal(
            &PostgresPrincipals::new(self.pool.clone()),
            &Argon2Passwords::new(1),
            &name.parse().unwrap(),
            &Password::new(PASSWORD.to_owned()),
        )
        .await
        .unwrap();
        let signed_in = self
            .send(
                Method::POST,
                "/api/session",
                "",
                Some(json!({ "name": name, "password": PASSWORD })),
            )
            .await;
        signed_in.body["cookie"].as_str().unwrap().to_owned()
    }

    /// An install administrator named `name`; answers its session cookie.
    async fn administrator_named(&self, name: &str) -> String {
        let cookie = self.signed_in_as(name).await;
        appoint_install_administrator(
            &PostgresPrincipals::new(self.pool.clone()),
            &PostgresGrants::new(self.pool.clone()),
            &name.parse().unwrap(),
        )
        .await
        .unwrap();
        cookie
    }

    async fn service_account(&self, name: &str) {
        PostgresPrincipals::new(self.pool.clone())
            .create_service(&name.parse().unwrap())
            .await
            .unwrap();
    }

    /// A person `inviter` invited, not yet joined.
    async fn invited(&self, name: &str, inviter: &str) {
        let inviter = PostgresPrincipals::new(self.pool.clone())
            .named(&inviter.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        PostgresInvitations::new(self.pool.clone())
            .issue(
                &name.parse().unwrap(),
                inviter,
                &InvitationSecret::generate().hash(),
                std::time::Duration::from_secs(3600),
            )
            .await
            .unwrap();
    }

    /// The page of principals named after `after`, as a cursor names it.
    async fn page_after(&self, cookie: &str, after: &str) -> Answer {
        self.send(
            Method::GET,
            &format!("/api/principals?after={after}"),
            cookie,
            None,
        )
        .await
    }
}

fn names(page: &Answer) -> Vec<&str> {
    page.body["principals"]
        .as_array()
        .expect("a page of principals")
        .iter()
        .map(|principal| principal["name"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn lists_the_principals_by_name_to_an_install_administrator() {
    let install = install().await;
    let prefix = a_prefix();
    let cookie = install.administrator_named(&format!("{prefix}b")).await;
    install.service_account(&format!("{prefix}a")).await;

    let page = install.page_after(&cookie, &prefix).await;

    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert_eq!(
        names(&page)[..2],
        [format!("{prefix}a"), format!("{prefix}b")]
    );
}

#[tokio::test]
async fn offers_to_reset_a_person_s_second_factors() {
    let install = install().await;
    let prefix = a_prefix();
    let name = format!("{prefix}a");
    let cookie = install.administrator_named(&name).await;

    let page = install.page_after(&cookie, &prefix).await;

    assert_eq!(page.body["principals"][0]["kind"], "person");
    assert_eq!(
        page.body["principals"][0]["affordances"]["resetFactors"],
        json!({ "method": "DELETE", "href": format!("/api/principals/{name}/second-factors") })
    );
}

#[tokio::test]
async fn offers_no_factor_reset_for_a_service_account() {
    let install = install().await;
    let prefix = a_prefix();
    let cookie = install.administrator_named(&format!("{prefix}b")).await;
    install.service_account(&format!("{prefix}a")).await;

    let page = install.page_after(&cookie, &prefix).await;

    assert_eq!(page.body["principals"][0]["kind"], "service");
    assert_eq!(
        page.body["principals"][0]["affordances"].get("resetFactors"),
        None
    );
}

#[tokio::test]
async fn offers_nothing_on_a_service_account_out_of_use() {
    let install = install().await;
    let prefix = a_prefix();
    let name = format!("{prefix}a");
    let cookie = install.administrator_named(&format!("{prefix}b")).await;
    install.service_account(&name).await;
    sqlx::query("UPDATE principal SET state = 'ended' WHERE name = $1")
        .bind(&name)
        .execute(&install.pool)
        .await
        .unwrap();

    let page = install.page_after(&cookie, &prefix).await;

    let listed = &page.body["principals"][0];
    assert_eq!(
        (&listed["accessEnded"], &listed["affordances"]),
        (&json!(true), &json!({}))
    );
}

#[tokio::test]
async fn offers_to_issue_a_reset_link_for_a_person_who_signs_in_with_a_password() {
    let install = install().await;
    let prefix = a_prefix();
    let cookie = install.administrator_named(&format!("{prefix}a")).await;

    let page = install.page_after(&cookie, &prefix).await;

    assert_eq!(
        page.body["principals"][0]["affordances"]["issueResetLink"],
        json!({ "method": "POST", "href": "/api/password-resets" })
    );
}

#[tokio::test]
async fn offers_no_reset_link_for_a_service_account() {
    let install = install().await;
    let prefix = a_prefix();
    let cookie = install.administrator_named(&format!("{prefix}b")).await;
    install.service_account(&format!("{prefix}a")).await;

    let page = install.page_after(&cookie, &prefix).await;

    assert_eq!(
        page.body["principals"][0]["affordances"].get("issueResetLink"),
        None
    );
}

#[tokio::test]
async fn offers_no_reset_link_for_a_person_who_signs_in_through_a_provider() {
    let install = install().await;
    let prefix = a_prefix();
    let name = format!("{prefix}a");
    let cookie = install.administrator_named(&name).await;
    sqlx::query(
        "INSERT INTO provider_identity (principal_id, issuer, subject)
         SELECT id, 'https://provider.example', $1 FROM principal WHERE name = $1",
    )
    .bind(&name)
    .execute(&install.pool)
    .await
    .unwrap();

    let page = install.page_after(&cookie, &prefix).await;

    assert_eq!(
        page.body["principals"][0]["affordances"].get("issueResetLink"),
        None
    );
}

#[tokio::test]
async fn leaves_out_a_person_invited_and_not_yet_joined() {
    let install = install().await;
    let prefix = a_prefix();
    let administrator = format!("{prefix}b");
    let cookie = install.administrator_named(&administrator).await;
    install.invited(&format!("{prefix}a"), &administrator).await;

    let page = install.page_after(&cookie, &prefix).await;

    assert_eq!(names(&page)[0], format!("{prefix}b"));
}

#[tokio::test]
async fn pages_by_name_and_leads_to_the_next_page() {
    let install = install().await;
    let prefix = a_prefix();
    let cookie = install.administrator_named(&format!("{prefix}z")).await;
    for at in 0..=PAGE {
        install.service_account(&format!("{prefix}{at:03}")).await;
    }

    let first = install.page_after(&cookie, &prefix).await;
    let next = first.body["next"]["href"].as_str().expect("a next page");
    let second = install.send(Method::GET, next, &cookie, None).await;

    assert_eq!(names(&first).len(), PAGE);
    assert_eq!(names(&first)[PAGE - 1], format!("{prefix}099"));
    assert_eq!(names(&second)[0], format!("{prefix}100"));
}

#[tokio::test]
async fn refuses_a_caller_who_does_not_administer_the_install() {
    let install = install().await;
    let cookie = install.signed_in_as(&a_prefix()).await;

    let page = install
        .send(Method::GET, "/api/principals", &cookie, None)
        .await;

    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert_eq!(
        page.body["type"],
        "urn:vauban:problem:not-install-administrator"
    );
}

#[tokio::test]
async fn refuses_a_request_without_a_session() {
    let install = install().await;

    let page = install.send(Method::GET, "/api/principals", "", None).await;

    assert_eq!(page.status, StatusCode::UNAUTHORIZED);
}
