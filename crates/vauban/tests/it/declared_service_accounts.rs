//! The service accounts the access declaration lists, made and taken out of use as it is applied.

use std::path::PathBuf;
use std::process::Output;
use std::time::Duration;

use sqlx::PgPool;
use vauban_identity::application::{Principals, Tokens};
use vauban_identity::domain::{TokenKind, TokenScope, TokenSecret, TokenTerms};
use vauban_identity::infrastructure::postgres::{PostgresPrincipals, PostgresTokens};

use crate::own_database::OwnDatabase;

const LISTED: &str =
    r#"{"service-accounts": {"ci": {}}, "repositories": {"web": {"read": ["ci"]}}}"#;
const NONE_LISTED: &str = r#"{"service-accounts": {}}"#;
const NOTHING_SAID: &str = "{}";

struct Install {
    database: OwnDatabase,
    pool: PgPool,
}

impl Install {
    async fn new() -> Self {
        let database = OwnDatabase::migrated().await;
        let pool = database.pool().await;
        Self { database, pool }
    }

    fn applies(&self, access: &str) -> Output {
        let directory =
            std::env::temp_dir().join(format!("accounts-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(&directory).expect("a directory of the spec's own");
        let file: PathBuf = directory.join("access.json");
        std::fs::write(&file, access).expect("the access file is written");
        self.database
            .vauban("maintain")
            .arg("--apply-declaration")
            .env("VAUBAN_REPOSITORIES", "web")
            .env("VAUBAN_ACCESS_FILE", &file)
            .output()
            .expect("vauban maintain runs")
    }

    /// What `maintain` says once it has applied `access`.
    fn said_applying(&self, access: &str) -> String {
        let output = self.applies(access);
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).expect("what it says is text")
    }

    async fn creates_by_hand(&self, account: &str) {
        PostgresPrincipals::new(self.pool.clone())
            .create_service(&account.parse().expect("a name"))
            .await
            .expect("the account is kept")
            .expect("its name was free");
    }

    /// A token minted for the service account.
    async fn token_of(&self, account: &str) -> TokenSecret {
        let owner = PostgresPrincipals::new(self.pool.clone())
            .service_in_use(&account.parse().expect("a name"))
            .await
            .expect("the principals are readable")
            .expect("the account is in use");
        let terms = TokenTerms::new(
            owner,
            "pipeline".parse().expect("a token name"),
            TokenKind::Service,
            TokenScope::Everything,
            Duration::from_secs(7 * 24 * 60 * 60),
        )
        .expect("a week is allowed");
        let secret = TokenSecret::generate();
        PostgresTokens::new(self.pool.clone())
            .mint(&terms, &secret.hash())
            .await
            .expect("the token is kept")
            .expect("its name was free");
        secret
    }

    async fn is_accepted(&self, token: &TokenSecret) -> bool {
        PostgresTokens::new(self.pool.clone())
            .live_by_secret(&token.hash())
            .await
            .expect("the tokens are readable")
            .is_some()
    }

    /// Whether the account is in use, and may read the repository.
    async fn standing(&self, account: &str) -> (bool, bool) {
        sqlx::query_as(
            "SELECT state = 'active',
                    EXISTS (SELECT 1 FROM permission_grant g
                             WHERE g.principal_id = principal.id AND g.action = 'read')
             FROM principal WHERE name = $1 AND kind = 'service'",
        )
        .bind(account)
        .fetch_optional(&self.pool)
        .await
        .expect("the principals are readable")
        .unwrap_or_default()
    }

    /// The outcome of each decision the audit record holds `code` under, in order.
    async fn outcomes_of(&self, code: &str) -> Vec<String> {
        let audit = PgPool::connect(&self.database.audit_url())
            .await
            .expect("the audit writer connects");
        sqlx::query_scalar("SELECT outcome FROM audit_record WHERE code = $1 ORDER BY id")
            .bind(code)
            .fetch_all(&audit)
            .await
            .expect("the audit writer reads the record")
    }

    /// How many times the audit record holds `code`.
    async fn audited(&self, code: &str) -> i64 {
        let audit = PgPool::connect(&self.database.audit_url())
            .await
            .expect("the audit writer connects");
        sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE code = $1")
            .bind(code)
            .fetch_one(&audit)
            .await
            .expect("the audit writer reads the record")
    }
}

#[tokio::test]
async fn a_service_account_listed_exists_with_the_rights_declared_for_it() {
    let install = Install::new().await;

    let said = install.said_applying(LISTED);

    assert_eq!(
        (
            install.standing("ci").await,
            said.contains("declared the service accounts `ci`"),
            install.audited("service_account_declared").await
        ),
        ((true, true), true, 1),
        "{said}"
    );
}

#[tokio::test]
async fn a_service_account_listed_is_recorded_as_permitted() {
    let install = Install::new().await;

    install.said_applying(LISTED);

    assert_eq!(
        install.outcomes_of("service_account_declared").await,
        ["permitted"]
    );
}

#[tokio::test]
async fn applying_the_same_list_again_changes_nothing() {
    let install = Install::new().await;
    install.said_applying(LISTED);
    let token = install.token_of("ci").await;

    let said = install.said_applying(LISTED);

    assert_eq!(
        (
            install.is_accepted(&token).await,
            said.contains("service account"),
            install.audited("service_account_declared").await
        ),
        (true, false, 1),
        "{said}"
    );
}

#[tokio::test]
async fn one_taken_off_the_list_is_out_of_use_with_its_tokens_refused_and_its_rights_gone() {
    let install = Install::new().await;
    install.said_applying(LISTED);
    let token = install.token_of("ci").await;

    let said = install.said_applying(NONE_LISTED);

    assert_eq!(
        (
            install.standing("ci").await,
            install.is_accepted(&token).await,
            said.contains("took the service accounts `ci` out of use"),
            install.audited("access_ended").await
        ),
        ((false, false), false, true, 1),
        "{said}"
    );
}

#[tokio::test]
async fn one_listed_again_is_in_use_and_needs_new_tokens() {
    let install = Install::new().await;
    install.said_applying(LISTED);
    let former = install.token_of("ci").await;
    install.said_applying(NONE_LISTED);

    install.said_applying(LISTED);

    assert_eq!(
        (
            install.standing("ci").await,
            install.is_accepted(&former).await
        ),
        ((true, true), false)
    );
}

#[tokio::test]
async fn a_declaration_that_says_nothing_of_service_accounts_leaves_them_in_use() {
    let install = Install::new().await;
    install.said_applying(LISTED);
    let token = install.token_of("ci").await;

    install.said_applying(NOTHING_SAID);

    assert!(install.is_accepted(&token).await);
}

#[tokio::test]
async fn one_created_by_hand_and_never_listed_is_left_as_it_is() {
    let install = Install::new().await;
    install.creates_by_hand("by-hand").await;
    let token = install.token_of("by-hand").await;

    install.said_applying(NONE_LISTED);

    assert!(install.is_accepted(&token).await);
}

#[tokio::test]
async fn one_created_by_hand_keeps_its_tokens_once_listed() {
    let install = Install::new().await;
    install.creates_by_hand("ci").await;
    let token = install.token_of("ci").await;

    install.said_applying(LISTED);

    assert!(install.is_accepted(&token).await);
}

#[tokio::test]
async fn one_created_by_hand_then_listed_goes_out_of_use_with_the_list() {
    let install = Install::new().await;
    install.creates_by_hand("ci").await;
    install.said_applying(LISTED);

    install.said_applying(NONE_LISTED);

    assert_eq!(install.standing("ci").await, (false, false));
}

#[tokio::test]
async fn a_name_a_person_holds_is_refused_by_that_name_before_anything_is_applied() {
    let install = Install::new().await;
    sqlx::query("INSERT INTO principal (id, name) VALUES (gen_random_uuid(), 'ci')")
        .execute(&install.pool)
        .await
        .expect("a person is kept");

    let output = install.applies(LISTED);

    let said = String::from_utf8_lossy(&output.stderr);
    let repositories: i64 = sqlx::query_scalar("SELECT count(*) FROM repository")
        .fetch_one(&install.pool)
        .await
        .expect("the repositories are readable");
    assert_eq!(
        (output.status.success(), said.contains("`ci`"), repositories),
        (false, true, 0),
        "{said}"
    );
}
