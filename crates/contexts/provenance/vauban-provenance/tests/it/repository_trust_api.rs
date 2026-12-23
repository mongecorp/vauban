//! `/api/repository-trust/{name}`: whom a repository trusts to sign, read by whoever may read the
//! repository and declared, over the version read, by whoever may set its policy.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditError, AuditEvent, Authorisation, AuthorisationError, Caller,
    Decision, IdentityError, Outcome, PrincipalId, Resource, Sessions,
};
use vauban_provenance::application::port::{
    RepositoriesUnavailable, RepositoryAuthorities, TrustPolicies, TrustPoliciesError,
};
use vauban_provenance::domain::{Signer, TrustPolicy};
use vauban_provenance::infrastructure::http::{RepositoryTrustApi, repository_trust_router};

const SESSION: &str = "vauban_session=a-live-session";
const HERE: &str = "/api/repository-trust/acme/app";
const KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJ0zV17pJY5lcrJjyWiPoGSBezCXX\n9NKV7UKHQjmSIIZk5UiVQtfrNu7xwUzjchFJsdPIttTevj4Rl8mmtquRLg==\n-----END PUBLIC KEY-----\n";

fn acme_app() -> Uuid {
    Uuid::from_u128(42)
}

fn alice() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(7))
}

fn releases() -> Value {
    json!({
        "identity": "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main",
        "issuer": "https://token.actions.githubusercontent.com",
    })
}

/// The release workflow, trusted on any version tag.
fn any_release() -> Value {
    json!({
        "workflow": "https://github.com/acme/app/.github/workflows/release.yml",
        "issuer": "https://token.actions.githubusercontent.com",
    })
}

/// The trust policies kept, by repository.
#[derive(Clone, Default)]
struct Kept(Arc<Mutex<HashMap<Uuid, TrustPolicy>>>);

impl Kept {
    fn holding(policy: TrustPolicy) -> Self {
        let kept = Self::default();
        kept.0
            .lock()
            .expect("unpoisoned")
            .insert(policy.repository, policy);
        kept
    }

    fn of(&self, repository: Uuid) -> Option<TrustPolicy> {
        self.0.lock().expect("unpoisoned").get(&repository).cloned()
    }
}

impl TrustPolicies for Kept {
    async fn current(&self, repository: Uuid) -> Result<TrustPolicy, TrustPoliciesError> {
        Ok(self
            .of(repository)
            .unwrap_or_else(|| TrustPolicy::none(repository)))
    }

    async fn keep(&self, policy: &TrustPolicy, _: &str) -> Result<(), TrustPoliciesError> {
        let mut kept = self.0.lock().expect("unpoisoned");
        let in_force = kept.get(&policy.repository).map_or(0, |kept| kept.version);
        if in_force + 1 != policy.version {
            return Err(TrustPoliciesError::Superseded);
        }
        kept.insert(policy.repository, policy.clone());
        Ok(())
    }
}

/// The registry's declared repositories: only acme/app.
struct Declared;

impl RepositoryAuthorities for Declared {
    async fn authority_named(&self, name: &str) -> Result<Option<Uuid>, RepositoriesUnavailable> {
        Ok((name == "acme/app").then(acme_app))
    }
}

/// What the caller may do on acme/app.
struct Grants(Vec<Action>);

impl Authorisation for Grants {
    async fn check(
        &self,
        actor: PrincipalId,
        action: Action,
        resource: Resource,
    ) -> Result<Decision, AuthorisationError> {
        assert_eq!(resource, Resource::repository(acme_app()));
        Ok(if self.0.contains(&action) {
            Decision::permitted(actor, action, resource)
        } else {
            Decision::denied(actor, action, resource)
        })
    }
}

/// An event recorded, with the repository its decision was on and that decision's outcome.
type Event = (AuditCode, Option<Uuid>, Outcome);

#[derive(Clone, Default)]
struct Recorded(Arc<Mutex<Vec<Event>>>);

impl Recorded {
    fn events(&self) -> Vec<Event> {
        self.0.lock().expect("unpoisoned").clone()
    }
}

impl Audit for Recorded {
    async fn record(&self, decision: &Decision, event: AuditEvent) -> Result<(), AuditError> {
        self.0.lock().expect("unpoisoned").push((
            event.code,
            decision.resource().repository_id(),
            decision.outcome(),
        ));
        Ok(())
    }
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION).then(|| Caller::unscoped(alice())))
    }
}

struct Install {
    kept: Kept,
    grants: Vec<Action>,
    recorded: Recorded,
}

impl Install {
    fn granting(grants: &[Action]) -> Self {
        Self {
            kept: Kept::default(),
            grants: grants.to_vec(),
            recorded: Recorded::default(),
        }
    }

    fn holding(policy: TrustPolicy, grants: &[Action]) -> Self {
        Self {
            kept: Kept::holding(policy),
            ..Self::granting(grants)
        }
    }

    fn router(&self) -> Router {
        repository_trust_router(RepositoryTrustApi::new(
            self.kept.clone(),
            Declared,
            Grants(self.grants.clone()),
            self.recorded.clone(),
            Session,
        ))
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

    async fn read(&self, path: &str, cookie: &str) -> (StatusCode, Option<String>, Value) {
        let request = Request::get(path)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .expect("a request");
        self.send(request).await
    }

    async fn declare(
        &self,
        path: &str,
        if_match: Option<&str>,
        declaration: Value,
    ) -> (StatusCode, Option<String>, Value) {
        let mut request = Request::builder()
            .method(Method::PUT)
            .uri(path)
            .header(header::COOKIE, SESSION)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(if_match) = if_match {
            request = request.header(header::IF_MATCH, if_match);
        }
        let body = Body::from(declaration.to_string());
        self.send(request.body(body).expect("a request")).await
    }
}

fn declared_once() -> TrustPolicy {
    TrustPolicy {
        repository: acme_app(),
        version: 1,
        signers: vec![serde_json::from_value::<Signer>(releases()).expect("a signer")],
        workflows: Vec::new(),
        keys: vec![KEY.to_owned()],

        algorithms: None,
    }
}

#[tokio::test]
async fn a_repository_that_declared_no_trust_policy_trusts_nobody() {
    let install = Install::granting(&[Action::Read]);

    let (status, etag, trust) = install.read(HERE, SESSION).await;

    assert_eq!(
        (status, etag.as_deref(), &trust["signers"], &trust["keys"]),
        (StatusCode::OK, Some("\"0\""), &json!([]), &json!([]))
    );
}

#[tokio::test]
async fn reads_the_signers_and_keys_declared_with_the_version_as_the_etag() {
    let install = Install::holding(declared_once(), &[Action::Read]);

    let (_, etag, trust) = install.read(HERE, SESSION).await;

    assert_eq!(
        (etag.as_deref(), trust),
        (
            Some("\"1\""),
            json!({
                "repository": "acme/app",
                "version": 1,
                "signers": [releases()],
                "keys": [{
                    "key": KEY,
                    "algorithm": "ecdsa-p256",
                    "fingerprint":
                        "sha256:921f1ae0c8e16057c4fd74ee4f55c678f5aece5f049b8ed4e6454e895f5a9577",
                    "isReadable": true,
                }],
                "areKeysVerified": true,
                "links": { "self": { "method": "GET", "href": HERE } },
            })
        )
    );
}

#[tokio::test]
async fn says_a_signature_made_with_a_declared_key_is_verified() {
    let install = Install::holding(declared_once(), &[Action::Read]);

    let (_, _, trust) = install.read(HERE, SESSION).await;

    assert_eq!(trust["areKeysVerified"], json!(true));
}

#[tokio::test]
async fn offers_declaring_to_whoever_may_set_the_repository_s_policy() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);

    let (_, _, trust) = install.read(HERE, SESSION).await;

    assert_eq!(
        trust["links"]["declare"],
        json!({ "method": "PUT", "href": HERE })
    );
}

#[tokio::test]
async fn answers_a_repository_the_caller_may_not_read_as_unknown() {
    let install = Install::granting(&[Action::SetPolicy]);

    let (status, _, _) = install.read(HERE, SESSION).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn answers_a_repository_never_declared_as_unknown() {
    let install = Install::granting(&[Action::Read]);

    let (status, _, _) = install
        .read("/api/repository-trust/acme/other", SESSION)
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn asks_whoever_is_signed_out_to_sign_in() {
    let install = Install::granting(&[Action::Read]);

    let (status, _, _) = install.read(HERE, "vauban_session=expired").await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn keeps_a_declaration_as_the_next_version() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);

    let (status, etag, _) = install
        .declare(
            HERE,
            Some("\"0\""),
            json!({ "signers": [releases()], "keys": [KEY] }),
        )
        .await;

    assert_eq!(
        (status, etag.as_deref(), install.kept.of(acme_app())),
        (StatusCode::NO_CONTENT, Some("\"1\""), Some(declared_once()))
    );
}

#[tokio::test]
async fn records_a_declaration_against_the_repository() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);

    install
        .declare(HERE, Some("\"0\""), json!({ "signers": [releases()] }))
        .await;

    assert_eq!(
        install.recorded.events(),
        vec![(
            AuditCode::TrustPolicyDeclared,
            Some(acme_app()),
            Outcome::Permitted
        )]
    );
}

#[tokio::test]
async fn records_a_declaration_refused_to_whoever_may_only_read_the_repository() {
    let install = Install::granting(&[Action::Read]);

    install
        .declare(HERE, Some("\"0\""), json!({ "signers": [releases()] }))
        .await;

    assert_eq!(
        install.recorded.events(),
        vec![(
            AuditCode::TrustPolicyDeclared,
            Some(acme_app()),
            Outcome::Denied
        )]
    );
}

#[tokio::test]
async fn refuses_a_declaration_from_whoever_may_only_read_the_repository() {
    let install = Install::granting(&[Action::Read]);

    let (status, _, _) = install
        .declare(HERE, Some("\"0\""), json!({ "signers": [releases()] }))
        .await;

    assert_eq!(
        (status, install.kept.of(acme_app())),
        (StatusCode::FORBIDDEN, None)
    );
}

#[tokio::test]
async fn answers_a_declaration_on_a_repository_the_caller_may_not_read_as_unknown() {
    let install = Install::granting(&[Action::SetPolicy]);

    let (status, _, _) = install
        .declare(HERE, Some("\"0\""), json!({ "signers": [releases()] }))
        .await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn refuses_a_declaration_over_a_version_since_superseded() {
    let install = Install::holding(declared_once(), &[Action::Read, Action::SetPolicy]);

    let (status, _, _) = install
        .declare(HERE, Some("\"0\""), json!({ "signers": [] }))
        .await;

    assert_eq!(
        (status, install.kept.of(acme_app())),
        (StatusCode::PRECONDITION_FAILED, Some(declared_once()))
    );
}

#[tokio::test]
async fn refuses_a_declaration_that_names_no_version_read() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);

    let (status, _, _) = install
        .declare(HERE, None, json!({ "signers": [releases()] }))
        .await;

    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
}

#[tokio::test]
async fn refuses_a_declaration_with_a_key_nothing_can_be_verified_with_and_keeps_nothing() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);

    let (status, _, problem) = install
        .declare(HERE, Some("\"0\""), json!({ "keys": ["not a key"] }))
        .await;

    assert_eq!(
        (status, &problem["type"], install.kept.of(acme_app())),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!("urn:vauban:problem:trust-policy-unreadable"),
            None
        )
    );
}

#[tokio::test]
async fn reads_back_a_workflow_trusted_on_any_version_tag_apart_from_an_exact_identity() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);
    install
        .declare(
            HERE,
            Some("\"0\""),
            json!({ "signers": [any_release(), releases()] }),
        )
        .await;

    let (_, _, trust) = install.read(HERE, SESSION).await;

    assert_eq!(trust["signers"], json!([releases(), any_release()]));
}

/// What declaring the one signer `named` is answered, and whether it was kept.
async fn declaring_one(named: Value) -> (StatusCode, String, bool) {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);
    let (status, _, problem) = install
        .declare(HERE, Some("\"0\""), json!({ "signers": [named] }))
        .await;
    let detail = problem["detail"].as_str().unwrap_or_default().to_owned();
    (status, detail, install.kept.of(acme_app()).is_some())
}

#[tokio::test]
async fn refuses_a_workflow_naming_a_ref_saying_which_field_does() {
    let mut pinned = any_release();
    pinned["workflow"] = releases()["identity"].clone();

    let (status, detail, is_kept) = declaring_one(pinned).await;

    assert_eq!((status, is_kept), (StatusCode::UNPROCESSABLE_ENTITY, false));
    assert!(
        detail.contains("a `workflow` is not its https address without the `@`"),
        "{detail}"
    );
}

#[tokio::test]
async fn refuses_a_signer_naming_both_an_identity_and_a_workflow() {
    let mut both = any_release();
    both["identity"] = releases()["identity"].clone();

    let (status, detail, is_kept) = declaring_one(both).await;

    assert_eq!((status, is_kept), (StatusCode::UNPROCESSABLE_ENTITY, false));
    assert!(
        detail.contains("names both an `identity` and a `workflow`"),
        "{detail}"
    );
}

#[tokio::test]
async fn refuses_a_signer_naming_neither_an_identity_nor_a_workflow() {
    let (status, detail, is_kept) = declaring_one(json!({ "issuer": releases()["issuer"] })).await;

    assert_eq!((status, is_kept), (StatusCode::UNPROCESSABLE_ENTITY, false));
    assert!(
        detail.contains("names no `identity` and no `workflow`"),
        "{detail}"
    );
}

#[tokio::test]
async fn refuses_a_signer_naming_a_field_it_does_not_know_and_keeps_nothing() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);
    let narrowed = json!({
        "identity": releases()["identity"],
        "issuer": releases()["issuer"],
        "ref": "refs/tags/v1",
    });

    let (status, _, _) = install
        .declare(HERE, Some("\"0\""), json!({ "signers": [narrowed] }))
        .await;

    assert_eq!(
        (status, install.kept.of(acme_app())),
        (StatusCode::UNPROCESSABLE_ENTITY, None)
    );
}

#[tokio::test]
async fn declaring_the_policy_in_force_again_keeps_its_version_and_records_nothing() {
    let install = Install::holding(declared_once(), &[Action::Read, Action::SetPolicy]);

    let (status, etag, _) = install
        .declare(
            HERE,
            Some("\"1\""),
            json!({ "signers": [releases()], "keys": [KEY] }),
        )
        .await;

    assert_eq!(
        (status, etag.as_deref(), install.recorded.events()),
        (StatusCode::NO_CONTENT, Some("\"1\""), vec![])
    );
}

#[tokio::test]
async fn refuses_a_declaration_naming_a_field_it_does_not_know_and_keeps_nothing() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);

    let (status, _, _) = install
        .declare(HERE, Some("\"0\""), json!({ "signer": [releases()] }))
        .await;

    assert_eq!(
        (status, install.kept.of(acme_app())),
        (StatusCode::UNPROCESSABLE_ENTITY, None)
    );
}

/// The trust declared once, keeping `keys` as they were kept.
fn keeping(keys: &[&str]) -> TrustPolicy {
    TrustPolicy {
        keys: keys.iter().map(|key| (*key).to_owned()).collect(),
        ..declared_once()
    }
}

#[tokio::test]
async fn answers_a_key_kept_with_text_around_it_as_the_public_key_alone() {
    let kept = format!("the release key\n{KEY}and another line\n");
    let install = Install::holding(keeping(&[&kept]), &[Action::Read]);

    let (_, _, trust) = install.read(HERE, SESSION).await;

    assert_eq!(
        trust["keys"],
        json!([{
            "key": KEY,
            "algorithm": "ecdsa-p256",
            "fingerprint": "sha256:921f1ae0c8e16057c4fd74ee4f55c678f5aece5f049b8ed4e6454e895f5a9577",
            "isReadable": true,
        }])
    );
}

#[tokio::test]
async fn answers_a_kept_key_no_signature_can_be_verified_with_as_unreadable_and_never_its_text() {
    let install = Install::holding(keeping(&["kept before it was checked"]), &[Action::Read]);

    let (_, _, trust) = install.read(HERE, SESSION).await;

    assert_eq!(trust["keys"], json!([{ "isReadable": false }]));
}

#[tokio::test]
async fn answers_each_key_whose_text_was_not_kept_as_unreadable() {
    let install = Install::holding(keeping(&["", ""]), &[Action::Read]);

    let (_, _, trust) = install.read(HERE, SESSION).await;

    assert_eq!(
        trust["keys"],
        json!([{ "isReadable": false }, { "isReadable": false }])
    );
}

#[tokio::test]
async fn keeps_the_public_key_alone_of_a_key_declared_with_text_around_it() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);
    let named = format!("the release key\n{KEY}");

    install
        .declare(HERE, Some("\"0\""), json!({ "keys": [named] }))
        .await;

    assert_eq!(
        install.kept.of(acme_app()).map(|policy| policy.keys),
        Some(vec![KEY.to_owned()])
    );
}

#[tokio::test]
async fn refuses_a_key_declared_beside_another_block_by_its_position_alone() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);
    let two = format!("{KEY}{KEY}");

    let (status, _, problem) = install
        .declare(HERE, Some("\"0\""), json!({ "keys": [KEY, two] }))
        .await;

    assert_eq!(
        (status, &problem["detail"], install.kept.of(acme_app())),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!(
                "The declaration is not a trust policy Vauban can keep: key 2 is not a public key a signature can be verified with."
            ),
            None
        )
    );
}

#[tokio::test]
async fn refuses_keys_sent_as_one_text_without_repeating_what_was_sent() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);

    let (status, _, problem) = install
        .declare(HERE, Some("\"0\""), json!({ "keys": KEY }))
        .await;

    assert_eq!(
        (status, &problem["detail"]),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!(
                "The declaration is not a trust policy Vauban can read: it names `signers`, each an `issuer` with an `identity` or a `workflow`, `keys`, a list of PEM public keys, and `algorithms`, a list of names, and nothing else."
            )
        )
    );
}

const ALL_BUT_P256: [&str; 4] = ["ecdsa-p384", "ecdsa-p521", "ed25519", "rsa"];

#[tokio::test]
async fn keeps_the_algorithms_a_declaration_accepts_and_answers_them() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);

    install
        .declare(
            HERE,
            Some("\"0\""),
            json!({ "signers": [releases()], "algorithms": ALL_BUT_P256 }),
        )
        .await;

    let (_, _, trust) = install.read(HERE, SESSION).await;
    assert_eq!(trust["algorithms"], json!(ALL_BUT_P256));
}

#[tokio::test]
async fn answers_no_algorithms_where_every_one_vauban_verifies_is_accepted() {
    let install = Install::holding(declared_once(), &[Action::Read]);

    let (_, _, trust) = install.read(HERE, SESSION).await;

    assert_eq!(trust.get("algorithms"), None);
}

#[tokio::test]
async fn withdrawing_an_algorithm_is_a_version_of_its_own_and_is_recorded() {
    let install = Install::holding(declared_once(), &[Action::Read, Action::SetPolicy]);

    let (status, etag, _) = install
        .declare(
            HERE,
            Some("\"1\""),
            json!({ "signers": [releases()], "keys": [KEY], "algorithms": ALL_BUT_P256 }),
        )
        .await;

    assert_eq!(
        (status, etag.as_deref(), install.recorded.events()),
        (
            StatusCode::NO_CONTENT,
            Some("\"2\""),
            vec![(
                AuditCode::TrustPolicyDeclared,
                Some(acme_app()),
                Outcome::Permitted
            )]
        )
    );
}

#[tokio::test]
async fn refuses_an_algorithm_vauban_does_not_verify_naming_it() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);

    let (status, _, problem) = install
        .declare(
            HERE,
            Some("\"0\""),
            json!({ "signers": [releases()], "algorithms": ["ml-dsa-65"] }),
        )
        .await;

    assert_eq!(
        (status, &problem["detail"], install.kept.of(acme_app())),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!(
                "The declaration is not a trust policy Vauban can keep: `ml-dsa-65` is not an algorithm Vauban verifies: it verifies ecdsa-p256, ecdsa-p384, ecdsa-p521, ed25519, rsa."
            ),
            None
        )
    );
}

const README: &str = include_str!("../../../../../../README.md");

/// The README's one `json` block: the declaration it shows.
fn readme_declaration() -> Value {
    let block = README
        .split("```json\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .unwrap_or_default();
    serde_json::from_str(block).unwrap_or_default()
}

#[tokio::test]
async fn keeps_the_signers_and_the_key_the_readme_declares() {
    let install = Install::granting(&[Action::Read, Action::SetPolicy]);

    let (status, _, _) = install
        .declare(HERE, Some("\"0\""), readme_declaration())
        .await;

    let declared = TrustPolicy {
        workflows: vec![serde_json::from_value(any_release()).expect("a workflow")],
        ..declared_once()
    };
    assert_eq!(
        (status, install.kept.of(acme_app())),
        (StatusCode::NO_CONTENT, Some(declared))
    );
}
