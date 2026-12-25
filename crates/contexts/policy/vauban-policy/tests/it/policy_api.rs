//! `/api/policy`: the policy in force, read with its rules and their authorship, and replaced by
//! a draft only over the version it was read at.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditError, AuditEvent, Authorisation, AuthorisationError, Caller,
    Decision, IdentityError, PrincipalId, PrincipalNames, Resource, Sessions,
};
use vauban_policy::application::PoliciesUnderNames;
use vauban_policy::application::port::{
    Policies, PoliciesError, ReachedRepositories, RepositoryNames, RepositoryNamesError,
};
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::http::{
    InheritedRulesApi, POLICY, PolicyApi, inherited_rules_router, policy_router,
};

const SESSION: &str = "vauban_session=a-live-session";
const VERSION: i64 = 3;

fn alice() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(7))
}

fn in_force() -> Policy {
    Policy::new(vec![AuthoredRule {
        id: "worst-findings".to_owned(),
        author: "bob".to_owned(),
        modified_at: datetime!(2026-12-01 09:00 UTC),
        disabled_for: vec!["staging/app".to_owned()],
        rule: Rule::SeverityThreshold {
            minimum: Severity::Critical,
        },
    }])
    .expect("one rule")
}

fn draft() -> String {
    Policy::new(vec![AuthoredRule {
        id: "signed".to_owned(),
        author: "anyone".to_owned(),
        modified_at: datetime!(2026-12-02 09:00 UTC),
        disabled_for: vec![],
        rule: Rule::SignatureRequired,
    }])
    .expect("one rule")
    .to_text()
}

/// The policy kept, one version after another.
#[derive(Clone)]
struct Kept(Arc<Mutex<(i64, Policy)>>);

impl Kept {
    fn holding(policy: Policy) -> Self {
        Self(Arc::new(Mutex::new((VERSION, policy))))
    }

    fn policy(&self) -> Policy {
        self.0.lock().expect("unpoisoned").1.clone()
    }

    fn version(&self) -> i64 {
        self.0.lock().expect("unpoisoned").0
    }
}

impl Policies for Kept {
    async fn current(&self) -> Result<(i64, Policy), PoliciesError> {
        Ok(self.0.lock().expect("unpoisoned").clone())
    }

    async fn current_version(&self) -> Result<i64, PoliciesError> {
        Ok(self.version())
    }

    async fn supersede(&self, superseded: i64, policy: &Policy) -> Result<i64, PoliciesError> {
        let mut kept = self.0.lock().expect("unpoisoned");
        if kept.0 != superseded {
            return Err(PoliciesError::Superseded);
        }
        *kept = (superseded + 1, policy.clone());
        Ok(kept.0)
    }
}

/// Whether the caller may set the install's policy.
struct Grants(bool);

impl Authorisation for Grants {
    async fn check(
        &self,
        actor: PrincipalId,
        action: Action,
        resource: Resource,
    ) -> Result<Decision, AuthorisationError> {
        assert_eq!((action, resource), (Action::SetPolicy, Resource::install()));
        Ok(if self.0 {
            Decision::permitted(actor, action, resource)
        } else {
            Decision::denied(actor, action, resource)
        })
    }
}

const STAGING: Uuid = Uuid::from_u128(21);

/// One declared repository, a remote under which everything is reached.
struct Repositories;

impl RepositoryNames for Repositories {
    async fn declared(&self) -> Result<Vec<(Uuid, String)>, RepositoryNamesError> {
        Ok(vec![(STAGING, "staging/app".to_owned())])
    }
}

impl ReachedRepositories for Repositories {
    async fn authority_of(&self, name: &str) -> Result<Option<Uuid>, RepositoryNamesError> {
        Ok(name.starts_with("staging/app").then_some(STAGING))
    }
}

/// The codes recorded, in order.
#[derive(Clone, Default)]
struct Recorded(Arc<Mutex<Vec<AuditCode>>>);

impl Recorded {
    fn codes(&self) -> Vec<AuditCode> {
        self.0.lock().expect("unpoisoned").clone()
    }
}

impl Audit for Recorded {
    async fn record(&self, _: &Decision, event: AuditEvent) -> Result<(), AuditError> {
        self.0.lock().expect("unpoisoned").push(event.code);
        Ok(())
    }
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION).then(|| Caller::unscoped(alice())))
    }
}

fn dana() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(9))
}

/// A principal the install no longer holds.
fn removed() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(11))
}

/// The principals the install holds: alice and dana.
struct Directory;

impl PrincipalNames for Directory {
    async fn names(
        &self,
        principals: &[PrincipalId],
    ) -> Result<HashMap<PrincipalId, String>, IdentityError> {
        let held = HashMap::from([(alice(), "alice"), (dana(), "dana")]);
        Ok(principals
            .iter()
            .filter_map(|principal| Some((*principal, held.get(principal)?.to_string())))
            .collect())
    }
}

/// The rule in force, last changed by `author` and kept by their id.
fn changed_by(author: PrincipalId) -> Policy {
    Policy::new(vec![AuthoredRule {
        author: author.as_uuid().to_string(),
        ..in_force().rules()[0].clone()
    }])
    .expect("one rule")
}

struct Install {
    kept: Kept,
    may_set_policy: bool,
    recorded: Recorded,
}

impl Install {
    fn new(may_set_policy: bool) -> Self {
        Self::holding(in_force(), may_set_policy)
    }

    fn holding(policy: Policy, may_set_policy: bool) -> Self {
        Self {
            kept: Kept::holding(policy),
            may_set_policy,
            recorded: Recorded::default(),
        }
    }

    fn router(&self) -> Router {
        policy_router(PolicyApi::new(
            self.kept.clone(),
            Grants(self.may_set_policy),
            self.recorded.clone(),
            Session,
            Directory,
            Repositories,
        ))
        .merge(inherited_rules_router(InheritedRulesApi {
            policies: PoliciesUnderNames {
                policies: self.kept.clone(),
                names: Repositories,
            },
            repositories: Repositories,
            sessions: Session,
            names: Directory,
        }))
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, Option<String>, Value) {
        let response = self.router().oneshot(request).await.expect("an answer");
        let status = response.status();
        let etag = response
            .headers()
            .get(header::ETAG)
            .map(|value| value.to_str().expect("an ASCII ETag").to_owned());
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        (
            status,
            etag,
            serde_json::from_slice(&body).unwrap_or_default(),
        )
    }

    async fn read(&self) -> (StatusCode, Option<String>, Value) {
        let request = Request::get(POLICY)
            .header(header::COOKIE, SESSION)
            .body(Body::empty())
            .expect("a request");
        self.send(request).await
    }

    async fn save(
        &self,
        if_match: Option<&str>,
        text: String,
    ) -> (StatusCode, Option<String>, Value) {
        let mut request = Request::builder()
            .method(Method::PUT)
            .uri(POLICY)
            .header(header::COOKIE, SESSION)
            .header(header::CONTENT_TYPE, "text/plain");
        if let Some(if_match) = if_match {
            request = request.header(header::IF_MATCH, if_match);
        }
        self.send(request.body(Body::from(text)).expect("a request"))
            .await
    }
}

#[tokio::test]
async fn reads_the_policy_in_force_with_its_version_as_the_etag() {
    let install = Install::new(true);

    let (status, etag, policy) = install.read().await;

    assert_eq!(
        (status, etag.as_deref(), &policy["version"], &policy["text"]),
        (
            StatusCode::OK,
            Some("\"3\""),
            &json!(3),
            &json!(in_force().to_text())
        )
    );
}

#[tokio::test]
async fn reads_each_rule_with_what_it_asks_and_who_last_changed_it() {
    let install = Install::new(true);

    let (_, _, policy) = install.read().await;

    assert_eq!(
        policy["rules"],
        json!([{
            "id": "worst-findings",
            "kind": "severity_threshold",
            "parameters": [{ "name": "minimum", "value": "critical" }],
            "authorName": "bob",
            "modifiedAt": "2026-12-01T09:00:00Z",
            "disabledFor": ["staging/app"],
        }])
    );
}

#[tokio::test]
async fn names_who_last_changed_a_rule_by_the_name_they_sign_in_with_and_never_by_their_id() {
    let install = Install::holding(changed_by(dana()), true);

    let (_, _, policy) = install.read().await;

    assert_eq!(
        (
            policy["rules"][0]["authorName"].as_str(),
            policy["text"]
                .as_str()
                .is_some_and(|text| text.contains("author = \"dana\"")),
            policy.to_string().contains(&dana().as_uuid().to_string())
        ),
        (Some("dana"), true, false)
    );
}

#[tokio::test]
async fn names_no_one_for_a_rule_whose_author_was_removed_and_never_shows_their_id() {
    let install = Install::holding(changed_by(removed()), true);

    let (_, _, policy) = install.read().await;

    let text = policy["text"].as_str().expect("the policy text");
    assert_eq!(
        (
            policy["rules"][0].get("authorName"),
            text.contains("author = \"a removed principal\""),
            text.contains(&removed().as_uuid().to_string())
        ),
        (None, true, false)
    );
}

#[tokio::test]
async fn keeps_who_last_changed_a_rule_by_their_id_when_someone_else_saves_the_text_read_with_names()
 {
    let install = Install::holding(changed_by(dana()), true);
    let (_, _, read) = install.read().await;
    let text = read["text"].as_str().expect("the policy text").to_owned();

    install.save(Some("\"3\""), text).await;

    assert_eq!(install.kept.policy(), changed_by(dana()));
}

#[tokio::test]
async fn keeps_a_removed_principal_s_id_when_the_text_naming_them_as_removed_is_saved() {
    let install = Install::holding(changed_by(removed()), true);
    let (_, _, read) = install.read().await;
    let text = read["text"].as_str().expect("the policy text").to_owned();

    install.save(Some("\"3\""), text).await;

    assert_eq!(install.kept.policy(), changed_by(removed()));
}

#[tokio::test]
async fn names_who_last_changed_a_rule_a_repository_inherits() {
    let install = Install::holding(changed_by(dana()), false);
    let request = Request::get("/api/policy/repositories/released/app")
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");

    let (_, _, inherited) = install.send(request).await;

    assert_eq!(inherited["rules"][0]["authorName"].as_str(), Some("dana"));
}

#[tokio::test]
async fn offers_previewing_and_saving_a_draft_to_who_may_set_policy() {
    let install = Install::new(true);

    let (_, _, policy) = install.read().await;

    assert_eq!(
        policy["affordances"],
        json!({
            "preview": { "method": "POST", "href": "/api/policy-previews" },
            "save": { "method": "PUT", "href": "/api/policy" },
        })
    );
}

#[tokio::test]
async fn offers_neither_previewing_nor_saving_to_who_may_not_set_policy() {
    let install = Install::new(false);

    let (status, _, policy) = install.read().await;

    assert_eq!(
        (status, &policy["affordances"]),
        (StatusCode::OK, &json!({}))
    );
}

#[tokio::test]
async fn puts_a_changed_draft_in_force_and_accounts_for_it() {
    let install = Install::new(true);

    let (status, etag, _) = install.save(Some("\"3\""), draft()).await;

    assert_eq!(
        (status, etag.as_deref(), install.kept.version()),
        (StatusCode::NO_CONTENT, Some("\"4\""), 4)
    );
    assert_eq!(install.recorded.codes(), [AuditCode::PolicyImported]);
}

#[tokio::test]
async fn refuses_the_change_to_who_may_not_set_policy() {
    let install = Install::new(false);

    let (status, _, problem) = install.save(Some("\"3\""), draft()).await;

    assert_eq!(
        (status, problem["type"].as_str(), install.kept.version()),
        (
            StatusCode::FORBIDDEN,
            Some("urn:vauban:problem:policy-change-forbidden"),
            VERSION
        )
    );
}

#[tokio::test]
async fn saving_the_text_in_force_keeps_its_version_says_so_and_accounts_for_nothing() {
    let install = Install::new(true);

    let (status, etag, kept) = install.save(Some("\"3\""), in_force().to_text()).await;

    assert_eq!(
        (status, etag.as_deref(), kept, install.kept.version()),
        (
            StatusCode::OK,
            Some("\"3\""),
            json!({ "version": VERSION }),
            VERSION
        )
    );
    assert!(install.recorded.codes().is_empty());
}

#[tokio::test]
async fn a_draft_that_differs_only_by_a_comment_keeps_the_version_in_force() {
    let install = Install::new(true);
    let commented = format!("# kept for the audit\n{}", in_force().to_text());

    let (status, _, kept) = install.save(Some("\"3\""), commented).await;

    assert_eq!(
        (status, kept, install.kept.version()),
        (StatusCode::OK, json!({ "version": VERSION }), VERSION)
    );
}

#[tokio::test]
async fn refuses_a_draft_read_over_a_version_no_longer_in_force() {
    let install = Install::new(true);

    let (status, _, problem) = install.save(Some("\"2\""), draft()).await;

    assert_eq!(
        (status, problem["type"].as_str(), install.kept.version()),
        (
            StatusCode::PRECONDITION_FAILED,
            Some("urn:vauban:problem:policy-changed-meanwhile"),
            VERSION
        )
    );
}

#[tokio::test]
async fn asks_which_version_a_draft_was_read_over() {
    let install = Install::new(true);

    let (status, _, _) = install.save(None, draft()).await;

    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
}

#[tokio::test]
async fn refuses_a_draft_that_is_not_a_policy() {
    let install = Install::new(true);

    let (status, _, problem) = install.save(Some("\"3\""), "rules = 3".to_owned()).await;

    assert_eq!(
        (status, problem["type"].as_str(), install.kept.version()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("urn:vauban:problem:policy-unreadable"),
            VERSION
        )
    );
}

#[tokio::test]
async fn names_the_rule_a_draft_holds_twice_when_it_refuses_it() {
    let install = Install::new(true);
    let twice = format!("{}\n{}", draft(), draft());

    let (status, _, problem) = install.save(Some("\"3\""), twice).await;

    assert_eq!(
        (status, problem["detail"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("The draft is not a policy Vauban can read: two rules are named `signed`.")
        )
    );
}

#[tokio::test]
async fn says_on_which_line_a_draft_cannot_be_read() {
    let install = Install::new(true);

    let (_, _, problem) = install.save(Some("\"3\""), "rules = 3".to_owned()).await;

    assert_eq!(
        problem["detail"].as_str(),
        Some(
            "The draft is not a policy Vauban can read: line 1, column 9: invalid type: integer \
             `3`, expected a sequence."
        )
    );
}

#[tokio::test]
async fn asks_a_signed_out_visitor_to_sign_in() {
    let install = Install::new(true);
    let request = Request::get(POLICY).body(Body::empty()).expect("a request");

    let (status, _, _) = install.send(request).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refuses_a_deeply_nested_draft_as_unreadable() {
    let install = Install::new(true);
    let nested = format!("rules = {}{}", "[".repeat(10_000), "]".repeat(10_000));

    let (status, _, problem) = install.save(Some("\"3\""), nested).await;

    assert_eq!(
        (status, problem["type"].as_str(), install.kept.version()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("urn:vauban:problem:policy-unreadable"),
            VERSION
        )
    );
}

/// The one rule in force disabled for a declared repository, for one reached under it and for one
/// nobody declared.
fn disabled_for_a_name_never_declared() -> Policy {
    let in_force = in_force();
    let rules = in_force.rules().iter().cloned();
    let rules = rules.map(|rule| AuthoredRule {
        disabled_for: ["stagign/app", "staging/app", "staging/app/library/nginx"]
            .map(str::to_owned)
            .to_vec(),
        ..rule
    });
    Policy::new(rules.collect()).expect("rules of distinct names")
}

#[tokio::test]
async fn names_the_repositories_nobody_declared_to_who_may_change_the_policy() {
    let install = Install::holding(disabled_for_a_name_never_declared(), true);

    let (_, _, read) = install.read().await;

    assert_eq!(read["undeclaredRepositories"], json!(["stagign/app"]));
}

#[tokio::test]
async fn names_no_repository_when_a_policy_is_disabled_for_declared_ones_alone() {
    let install = Install::new(true);

    let (_, _, read) = install.read().await;

    assert_eq!(read["undeclaredRepositories"], json!([]));
}

#[tokio::test]
async fn does_not_say_which_names_are_declared_to_who_may_not_change_the_policy() {
    let install = Install::holding(disabled_for_a_name_never_declared(), false);

    let (status, _, read) = install.read().await;

    assert_eq!(
        (status, read.get("undeclaredRepositories")),
        (StatusCode::OK, None)
    );
}

#[tokio::test]
async fn saves_a_policy_disabled_for_a_repository_nobody_declared() {
    let install = Install::new(true);

    let (status, _, _) = install
        .save(
            Some("\"3\""),
            disabled_for_a_name_never_declared().to_text(),
        )
        .await;

    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn reads_the_rules_a_repository_inherits() {
    let install = Install::new(false);
    let request = Request::get("/api/policy/repositories/released/app")
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");

    let (status, _, inherited) = install.send(request).await;

    assert_eq!(
        (status, inherited["rules"][0]["id"].as_str()),
        (StatusCode::OK, Some("worst-findings"))
    );
}

#[tokio::test]
async fn leaves_out_a_rule_the_repository_does_not_inherit() {
    let install = Install::new(false);
    let request = Request::get("/api/policy/repositories/staging/app")
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");

    let (status, _, inherited) = install.send(request).await;

    assert_eq!(
        (status, inherited["rules"].clone()),
        (StatusCode::OK, json!([]))
    );
}

#[tokio::test]
async fn leaves_out_a_rule_disabled_for_the_declared_repository_a_name_is_reached_under() {
    let install = Install::new(false);
    let request = Request::get("/api/policy/repositories/staging/app/library/nginx")
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");

    let (status, _, inherited) = install.send(request).await;

    assert_eq!(
        (status, inherited["rules"].clone()),
        (StatusCode::OK, json!([]))
    );
}

#[tokio::test]
async fn answers_a_name_no_repository_holds_as_it_would_any_other() {
    let install = Install::new(false);
    let request = Request::get("/api/policy/repositories/never/declared")
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");

    let (status, _, inherited) = install.send(request).await;

    assert_eq!(
        (status, inherited["rules"][0]["id"].as_str()),
        (StatusCode::OK, Some("worst-findings"))
    );
}

const RULE_WITHOUT_AUTHOR_OR_DATE: &str = "[[rules]]
id = \"signed\"

[rules.rule]
kind = \"signature_required\"
";

#[tokio::test]
async fn puts_in_force_a_draft_whose_rule_names_no_author_and_no_date() {
    let install = Install::new(true);

    let (status, _, _) = install
        .save(Some("\"3\""), RULE_WITHOUT_AUTHOR_OR_DATE.to_owned())
        .await;

    assert_eq!(
        (status, install.kept.version()),
        (StatusCode::NO_CONTENT, 4)
    );
}

#[tokio::test]
async fn signs_a_rule_saved_without_an_author_or_a_date_by_who_saved_it_and_when() {
    let install = Install::new(true);
    install
        .save(Some("\"3\""), RULE_WITHOUT_AUTHOR_OR_DATE.to_owned())
        .await;

    let (_, _, policy) = install.read().await;

    assert_eq!(
        (
            policy["rules"][0]["id"].clone(),
            policy["rules"][0]["authorName"].clone()
        ),
        (json!("signed"), json!("alice"))
    );
    let text = policy["text"].as_str().expect("the policy's text");
    assert!(
        text.contains("author = \"alice\"") && text.contains("modified_at = "),
        "{text}"
    );
}
