//! The token a declared service account takes from the Secret it names, as the declare Job applies it.

use std::path::Path;
use std::process::Output;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;
use sqlx::PgPool;
use vauban_identity::application::{Principals, Tokens};
use vauban_identity::domain::{TokenKind, TokenScope, TokenSecret, TokenTerms};
use vauban_identity::infrastructure::postgres::{PostgresPrincipals, PostgresTokens};

use crate::own_database::OwnDatabase;

/// `cluster` takes its token from the Secret `vauban-pull`, and may read `web`.
const FROM_THE_SECRET: &str = r#"{"service-accounts": {"cluster": {"token": {"secret": "vauban-pull"}}},
     "repositories": {"web": {"read": ["cluster"]}}}"#;
const WITHOUT_A_TOKEN: &str =
    r#"{"service-accounts": {"cluster": {}}, "repositories": {"web": {"read": ["cluster"]}}}"#;
const NOT_LISTED: &str = r#"{"service-accounts": {}}"#;

struct Install {
    database: OwnDatabase,
    pool: PgPool,
    mounted: tempfile::TempDir,
}

impl Install {
    async fn new() -> Self {
        let database = OwnDatabase::migrated().await;
        let pool = database.pool().await;
        let mounted = tempfile::tempdir().expect("a temporary directory");
        Self {
            database,
            pool,
            mounted,
        }
    }

    /// Puts `password` for `username` in the pull Secret `secret`, as a cluster holds it.
    fn holds(&self, secret: &str, username: &str, password: &str) {
        let auth = STANDARD.encode(format!("{username}:{password}"));
        let auths = json!({ "auths": { "vauban.example": { "auth": auth } } });
        self.holds_text(secret, &auths.to_string());
    }

    fn holds_text(&self, secret: &str, text: &str) {
        let folder = self.mounted.path().join("secrets").join(secret);
        std::fs::create_dir_all(&folder).expect("the Secret's folder");
        std::fs::write(folder.join(".dockerconfigjson"), text).expect("the Secret is written");
    }

    /// Puts a new token for `cluster` in the Secret `vauban-pull`.
    fn holds_a_new_token(&self) -> TokenSecret {
        let token = TokenSecret::generate();
        self.holds("vauban-pull", "cluster", &token.to_text());
        token
    }

    fn applies(&self, access: &str) -> Output {
        self.applies_reading(access, Some(&self.mounted.path().join("secrets")))
    }

    fn applies_reading(&self, access: &str, secrets: Option<&Path>) -> Output {
        let file = self.mounted.path().join("access.json");
        std::fs::write(&file, access).expect("the access file is written");
        let mut maintain = self.database.vauban("maintain");
        maintain
            .arg("--apply-declaration")
            .env("VAUBAN_REPOSITORIES", "web")
            .env("VAUBAN_ACCESS_FILE", &file);
        if let Some(secrets) = secrets {
            maintain.env("VAUBAN_PULL_SECRETS", secrets);
        }
        maintain.output().expect("vauban maintain runs")
    }

    /// What it says once it has applied `access`.
    fn said_applying(&self, access: &str) -> String {
        let output = self.applies(access);
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).expect("what it says is text")
    }

    /// What it says as it fails to apply `access`.
    fn said_refusing(&self, access: &str) -> String {
        let output = self.applies(access);
        assert!(!output.status.success(), "{output:?}");
        String::from_utf8(output.stderr).expect("what it says is text")
    }

    async fn is_accepted(&self, token: &TokenSecret) -> bool {
        PostgresTokens::new(self.pool.clone())
            .live_by_secret(&token.hash())
            .await
            .expect("the tokens are readable")
            .is_some()
    }

    /// A token issued to `account` in Settings, for a week.
    async fn issues(&self, account: &str) -> TokenSecret {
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

    async fn revokes(&self, token: &TokenSecret) {
        let hash = token.hash();
        sqlx::query("UPDATE token SET revoked_at = now() WHERE secret_hash = $1")
            .bind(&hash.0[..])
            .execute(&self.pool)
            .await
            .expect("the token is revoked");
    }

    /// Moves what is kept of every token `hours` into the past.
    async fn hours_pass(&self, hours: u32) {
        let past = format!("- interval '{hours} hours'");
        let statement = format!(
            "UPDATE vauban.token SET expires_at = expires_at {past},
                    first_expires_at = first_expires_at {past}"
        );
        self.database.as_superuser(&statement).await;
    }

    /// In how many days, rounded, `token` ends.
    async fn days_left(&self, token: &TokenSecret) -> i64 {
        sqlx::query_scalar(
            "SELECT round(EXTRACT(EPOCH FROM expires_at - now()) / 86400)::bigint
             FROM token WHERE secret_hash = $1",
        )
        .bind(&token.hash().0[..])
        .fetch_one(&self.pool)
        .await
        .expect("the token is kept")
    }

    async fn repositories(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM repository")
            .fetch_one(&self.pool)
            .await
            .expect("the repositories are readable")
    }

    /// The names of the tokens the audit record holds `code` for, in order.
    async fn audited(&self, code: &str) -> Vec<String> {
        let audit = PgPool::connect(&self.database.audit_url())
            .await
            .expect("the audit writer connects");
        let tokens: Vec<uuid::Uuid> = sqlx::query_scalar(
            "SELECT token FROM audit_record WHERE code = $1 AND principal IS NOT NULL ORDER BY id",
        )
        .bind(code)
        .fetch_all(&audit)
        .await
        .expect("the audit writer reads the record");
        let mut names = Vec::new();
        for token in tokens {
            names.push(
                sqlx::query_scalar("SELECT name FROM token WHERE id = $1")
                    .bind(token)
                    .fetch_one(&self.pool)
                    .await
                    .expect("the token is kept"),
            );
        }
        names
    }
}

#[tokio::test]
async fn an_account_signs_in_with_the_token_its_secret_holds() {
    let install = Install::new().await;
    let token = install.holds_a_new_token();

    let said = install.said_applying(FROM_THE_SECRET);

    assert_eq!(
        (
            install.is_accepted(&token).await,
            install.days_left(&token).await,
            said.contains("`cluster` takes its token from the Secret `vauban-pull`; it ends on 20"),
            install.audited("declared_token_received").await
        ),
        (true, 366, true, vec!["declared-1".to_owned()]),
        "{said}"
    );
}

#[tokio::test]
async fn applying_the_same_declaration_again_changes_nothing_and_says_when_the_token_ends() {
    let install = Install::new().await;
    let token = install.holds_a_new_token();
    let first = install.said_applying(FROM_THE_SECRET);
    install.hours_pass(48).await;

    let again = install.said_applying(FROM_THE_SECRET);

    assert_eq!(
        (
            install.days_left(&token).await,
            again.contains("it ends on"),
            again.contains("former"),
            install.audited("declared_token_received").await.len()
        ),
        (364, true, false, 1),
        "{first}{again}"
    );
}

#[tokio::test]
async fn a_token_put_in_its_place_is_taken_and_the_former_one_accepted_a_day() {
    let install = Install::new().await;
    let former = install.holds_a_new_token();
    install.said_applying(FROM_THE_SECRET);
    let next = install.holds_a_new_token();

    let said = install.said_applying(FROM_THE_SECRET);

    install.hours_pass(23).await;
    let within = (
        install.is_accepted(&former).await,
        install.is_accepted(&next).await,
    );
    install.hours_pass(2).await;
    let after = (
        install.is_accepted(&former).await,
        install.is_accepted(&next).await,
    );
    assert_eq!(
        (
            within,
            after,
            said.contains("the former token of `cluster` is accepted until 20"),
            install.audited("declared_token_ends_in_a_day").await
        ),
        (
            (true, true),
            (false, true),
            true,
            vec!["declared-1".to_owned()]
        ),
        "{said}"
    );
}

#[tokio::test]
async fn applying_again_gives_the_former_token_no_more_time() {
    let install = Install::new().await;
    let former = install.holds_a_new_token();
    install.said_applying(FROM_THE_SECRET);
    install.holds_a_new_token();
    install.said_applying(FROM_THE_SECRET);
    install.hours_pass(23).await;

    let said = install.said_applying(FROM_THE_SECRET);

    install.hours_pass(2).await;
    assert_eq!(
        (
            install.is_accepted(&former).await,
            said.contains("former"),
            install.audited("declared_token_ends_in_a_day").await.len()
        ),
        (false, false, 1),
        "{said}"
    );
}

#[tokio::test]
async fn the_former_token_put_back_within_the_day_is_declared_again_until_its_first_end() {
    let install = Install::new().await;
    let first = install.holds_a_new_token();
    install.said_applying(FROM_THE_SECRET);
    let second = install.holds_a_new_token();
    install.said_applying(FROM_THE_SECRET);
    install.holds("vauban-pull", "cluster", &first.to_text());

    install.said_applying(FROM_THE_SECRET);

    assert_eq!(
        (
            install.days_left(&first).await,
            install.days_left(&second).await
        ),
        (366, 1)
    );
}

#[tokio::test]
async fn a_token_replaced_more_than_a_day_ago_is_refused_and_the_one_in_use_kept() {
    let install = Install::new().await;
    let former = install.holds_a_new_token();
    install.said_applying(FROM_THE_SECRET);
    let in_use = install.holds_a_new_token();
    install.said_applying(FROM_THE_SECRET);
    install.hours_pass(25).await;
    install.holds("vauban-pull", "cluster", &former.to_text());

    let said = install.said_refusing(FROM_THE_SECRET);

    assert_eq!(
        (
            install.is_accepted(&former).await,
            install.is_accepted(&in_use).await,
            said.contains("`vauban-pull`") && said.contains("has ended")
        ),
        (false, true, true),
        "{said}"
    );
}

#[tokio::test]
async fn a_revoked_token_still_in_the_secret_is_refused_and_accounted_for() {
    let install = Install::new().await;
    let token = install.holds_a_new_token();
    install.said_applying(FROM_THE_SECRET);
    install.revokes(&token).await;

    let said = install.said_refusing(FROM_THE_SECRET);

    assert_eq!(
        (
            install.is_accepted(&token).await,
            said.contains("`vauban-pull`") && said.contains("was revoked"),
            install.audited("declared_token_refused").await
        ),
        (false, true, vec!["declared-1".to_owned()]),
        "{said}"
    );
}

#[tokio::test]
async fn a_missing_or_empty_secret_is_refused_by_name_and_the_token_in_use_kept() {
    for text in [None, Some(" ")] {
        let install = Install::new().await;
        let token = install.holds_a_new_token();
        install.said_applying(FROM_THE_SECRET);
        match text {
            None => std::fs::remove_dir_all(install.mounted.path().join("secrets/vauban-pull"))
                .expect("the Secret is gone"),
            Some(text) => install.holds_text("vauban-pull", text),
        }

        let said = install.said_refusing(FROM_THE_SECRET);

        assert_eq!(
            (
                install.is_accepted(&token).await,
                said.contains("`vauban-pull`") && said.contains("is missing or empty")
            ),
            (true, true),
            "{said}"
        );
    }
}

#[tokio::test]
async fn a_missing_secret_holds_back_nothing_else_of_the_declaration() {
    let install = Install::new().await;

    install.said_refusing(FROM_THE_SECRET);

    let may_read: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM permission_grant JOIN principal ON principal.id = principal_id
                         WHERE principal.name = 'cluster')",
    )
    .fetch_one(&install.pool)
    .await
    .expect("the grants are readable");
    assert_eq!((install.repositories().await, may_read), (1, true));
}

#[tokio::test]
async fn a_token_anybody_could_guess_is_refused_and_the_rest_applied() {
    let install = Install::new().await;
    install.holds("vauban-pull", "cluster", "hunter2");

    let said = install.said_refusing(FROM_THE_SECRET);

    assert_eq!(
        (
            install.repositories().await,
            said.contains("openssl rand") && said.contains("`cluster`"),
            said.contains("hunter2")
        ),
        (1, true, false),
        "{said}"
    );
}

#[tokio::test]
async fn a_secret_gone_wrong_holds_back_no_right_taken_away() {
    let install = Install::new().await;
    let in_use = install.holds_a_new_token();
    install.said_applying(FROM_THE_SECRET);
    install.holds_text("vauban-pull", "rotated badly");

    install.said_refusing(
        r#"{"service-accounts": {"cluster": {"token": {"secret": "vauban-pull"}}}}"#,
    );

    let may_read: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM permission_grant)")
        .fetch_one(&install.pool)
        .await
        .expect("the grants are readable");
    assert_eq!(
        (may_read, install.is_accepted(&in_use).await),
        (false, true)
    );
}

#[tokio::test]
async fn a_token_another_principal_holds_is_refused_and_the_rest_applied() {
    let install = Install::new().await;
    PostgresPrincipals::new(install.pool.clone())
        .create_service(&"ci".parse().expect("a name"))
        .await
        .expect("the account is kept");
    let theirs = install.issues("ci").await;
    install.holds("vauban-pull", "cluster", &theirs.to_text());

    let said = install.said_refusing(FROM_THE_SECRET);

    assert_eq!(
        (
            install.repositories().await,
            said.contains("another principal"),
            said.contains("`ci`")
        ),
        (1, true, false),
        "{said}"
    );
}

#[tokio::test]
async fn two_accounts_given_one_token_take_none_of_it() {
    let install = Install::new().await;
    let token = install.holds_a_new_token();
    install.holds("ci-pull", "ci", &token.to_text());

    let said = install.said_refusing(
        r#"{"service-accounts": {"ci": {"token": {"secret": "ci-pull"}},
                                 "cluster": {"token": {"secret": "vauban-pull"}}}}"#,
    );

    assert_eq!(
        (
            install.repositories().await,
            install.is_accepted(&token).await,
            said.contains("the Secret of `ci`") && said.contains("the Secret of `cluster`")
        ),
        (1, false, true),
        "{said}"
    );
}

#[tokio::test]
async fn a_token_issued_in_settings_is_taken_over_until_its_own_end() {
    let install = Install::new().await;
    install.said_applying(WITHOUT_A_TOKEN);
    let issued = install.issues("cluster").await;
    install.holds("vauban-pull", "cluster", &issued.to_text());

    let said = install.said_applying(FROM_THE_SECRET);

    assert_eq!(
        (
            install.days_left(&issued).await,
            said.contains("keeps its scope and its end")
        ),
        (7, true),
        "{said}"
    );
}

#[tokio::test]
async fn an_account_that_names_no_secret_any_more_keeps_its_token_a_day() {
    let install = Install::new().await;
    let declared = install.holds_a_new_token();
    install.said_applying(FROM_THE_SECRET);
    let issued = install.issues("cluster").await;

    let said = install.said_applying(WITHOUT_A_TOKEN);

    assert_eq!(
        (
            install.days_left(&declared).await,
            install.days_left(&issued).await,
            said.contains("`cluster` declares no token any more"),
            install.audited("declared_token_ends_in_a_day").await
        ),
        (1, 7, true, vec!["declared-1".to_owned()]),
        "{said}"
    );
}

#[tokio::test]
async fn an_account_listed_again_needs_a_new_token_in_its_secret() {
    let install = Install::new().await;
    let token = install.holds_a_new_token();
    install.said_applying(FROM_THE_SECRET);
    install.said_applying(NOT_LISTED);

    let said = install.said_refusing(FROM_THE_SECRET);

    assert_eq!(
        (
            install.is_accepted(&token).await,
            said.contains("was revoked")
        ),
        (false, true),
        "{said}"
    );
}

#[tokio::test]
async fn a_declaration_naming_a_secret_is_refused_where_none_is_mounted() {
    let install = Install::new().await;

    let output = install.applies_reading(FROM_THE_SECRET, None);

    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        (
            output.status.success(),
            install.repositories().await,
            said.contains("VAUBAN_PULL_SECRETS")
        ),
        (false, 0, true),
        "{said}"
    );
}

#[tokio::test]
async fn no_token_is_ever_said_whatever_comes_of_it() {
    let install = Install::new().await;
    let taken = install.holds_a_new_token();
    let mut said = vec![install.applies(FROM_THE_SECRET)];
    let next = install.holds_a_new_token();
    said.push(install.applies(FROM_THE_SECRET));
    install.revokes(&next).await;
    said.push(install.applies(FROM_THE_SECRET));
    let unread = TokenSecret::generate().to_text();
    install.holds_text("vauban-pull", &json!({ "auths": unread }).to_string());
    said.push(install.applies(FROM_THE_SECRET));

    let said: String = said.iter().map(|output| format!("{output:?}")).collect();

    assert!(
        ![taken.to_text(), next.to_text(), unread]
            .iter()
            .any(|token| said.contains(token))
    );
}
