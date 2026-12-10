//! `/api/repository-enforcement/{name}`: what enforcing policy on a repository would refuse, and
//! enforcing it.

use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_policy_contract::{Impact, ImpactPreview, PreviewUnavailable, RuleCount};
use vauban_registry::application::port::{
    AuditTrail, PolicySetting, ReadingError, Repositories, RepositoriesError, RepositoryReading,
};
use vauban_registry::domain::{
    Repository, RepositoryId, RepositoryKind, RepositoryName, RepositoryRules, UpstreamOutcome,
    UpstreamStanding,
};
use vauban_registry::infrastructure::http::{EnforcementApi, repository_enforcement_router};
use vauban_storage::contract::Digest;

const SESSION: &str = "vauban_session=a-live-session";

fn id(n: u128) -> RepositoryId {
    RepositoryId::from_uuid(Uuid::from_u128(n))
}

fn local(n: u128, name: &str, is_enforcement_enabled: bool) -> Repository {
    Repository::restore(
        id(n),
        name.parse().expect("a repository name"),
        RepositoryKind::Local,
        Ecosystem::Oci,
        is_enforcement_enabled,
        None,
        Vec::new(),
    )
}

/// The repositories kept, and the names enforcement was enabled on.
#[derive(Clone, Default)]
struct Kept {
    kept: Vec<Repository>,
    enabled: Arc<Mutex<Vec<String>>>,
}

impl Kept {
    fn holding(kept: Repository) -> Self {
        Self {
            kept: vec![kept],
            ..Self::default()
        }
    }

    fn enabled(&self) -> Vec<String> {
        self.enabled
            .lock()
            .expect("the enabled names are never poisoned")
            .clone()
    }
}

impl Repositories for Kept {
    async fn create(&self, _: &Repository) -> Result<(), RepositoriesError> {
        unreachable!("enforcing creates nothing")
    }

    async fn find(&self, wanted: &RepositoryName) -> Result<Option<Repository>, RepositoriesError> {
        Ok(self.kept.iter().find(|kept| kept.name() == wanted).cloned())
    }

    async fn retained(&self) -> Result<Vec<Repository>, RepositoriesError> {
        unreachable!("enforcing applies no retention")
    }

    async fn set_rules(
        &self,
        _: &RepositoryName,
        _: RepositoryRules,
    ) -> Result<(), RepositoriesError> {
        unreachable!("enforcing changes no rule")
    }

    async fn listed(&self) -> Result<Vec<Repository>, RepositoriesError> {
        unreachable!("enforcing lists nothing")
    }

    async fn record_upstream(
        &self,
        _: RepositoryId,
        _: UpstreamOutcome,
    ) -> Result<(), RepositoriesError> {
        unreachable!("enforcing records no upstream outcome")
    }

    async fn upstream_standing(
        &self,
        _: RepositoryId,
    ) -> Result<UpstreamStanding, RepositoriesError> {
        unreachable!("enforcing reads no upstream")
    }

    async fn enable_enforcement(&self, name: &RepositoryName) -> Result<(), RepositoriesError> {
        self.enabled
            .lock()
            .expect("the enabled names are never poisoned")
            .push(name.to_string());
        Ok(())
    }

    async fn disable_enforcement(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("enabling enforcement never disables it")
    }
}

/// The caller may read the repositories given.
struct Readable(Vec<RepositoryId>);

impl RepositoryReading for Readable {
    async fn readable(&self, _: &Caller) -> Result<Vec<RepositoryId>, ReadingError> {
        unreachable!("enforcing lists nothing")
    }

    async fn may_read(&self, _: &Caller, authority: RepositoryId) -> Result<bool, ReadingError> {
        Ok(self.0.contains(&authority))
    }
}

/// The caller may set the policy of the repositories given.
struct Settable(Vec<RepositoryId>);

impl PolicySetting for Settable {
    async fn may_set_policy(
        &self,
        _: &Caller,
        authority: RepositoryId,
    ) -> Result<bool, ReadingError> {
        Ok(self.0.contains(&authority))
    }
}

/// Enforcing would refuse two artefacts, one under each split, and serve one unevaluated.
struct Previewed;

impl ImpactPreview for Previewed {
    async fn of_enforcing(&self, _: &str) -> Result<Impact, PreviewUnavailable> {
        Ok(Impact {
            advisory_set: 42,
            judged: 5,
            refused: 2,
            refused_by_rule: vec![RuleCount {
                rule: "no-critical".to_owned(),
                artefacts: 2,
            }],
            served_unevaluated: 1,
            pulled_recently: Some(1),
            released: 1,
            neither: 0,
        })
    }
}

/// The repositories it accounted enforcement enabled on.
#[derive(Clone, Default)]
struct Trail(Arc<Mutex<Vec<String>>>);

impl Trail {
    fn enabled(&self) -> Vec<String> {
        self.0.lock().expect("the trail is never poisoned").clone()
    }
}

impl AuditTrail for Trail {
    async fn tag_move_refused(&self, _: &Caller, _: &Repository, _: &Digest) {}
    async fn manifest_deleted(&self, _: &Caller, _: &Repository, _: &Digest) {}
    async fn manifest_expired(&self, _: &Repository, _: &Digest) {}
    async fn promoted(&self, _: &Caller, _: &Repository, _: &Digest) {}
    async fn promotion_refused(&self, _: &Caller, _: &Repository, _: &Digest) {}

    async fn enforcement_enabled(&self, _: &Caller, repository: &Repository) {
        self.0
            .lock()
            .expect("the trail is never poisoned")
            .push(repository.name().to_string());
    }

    async fn enforcement_declared(&self, _: &Repository, _: bool) {
        unreachable!("the screen declares nothing")
    }
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

/// The installation the requests are sent to: what is kept, what the caller may read and set.
struct Install<'a> {
    kept: &'a Kept,
    readable: &'a [u128],
    settable: &'a [u128],
    trail: &'a Trail,
}

impl Install<'_> {
    async fn send(&self, method: Method, uri: &str) -> (StatusCode, Value) {
        let router = repository_enforcement_router(EnforcementApi::new(
            self.kept.clone(),
            Readable(self.readable.iter().map(|n| id(*n)).collect()),
            Settable(self.settable.iter().map(|n| id(*n)).collect()),
            Previewed,
            self.trail.clone(),
            Session,
        ));
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("cookie", SESSION)
            .body(Body::empty())
            .expect("a request");
        let response = router.oneshot(request).await.expect("a response");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}

const RELEASED: &str = "/api/repository-enforcement/released/app";

#[tokio::test]
async fn previews_what_enforcing_policy_would_refuse_before_it_is_enabled() {
    let kept = Kept::holding(local(1, "released/app", false));
    let trail = Trail::default();
    let install = Install {
        kept: &kept,
        readable: &[1],
        settable: &[1],
        trail: &trail,
    };

    let (status, impact) = install.send(Method::GET, RELEASED).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        impact,
        json!({
            "advisorySet": 42,
            "judged": 5,
            "refused": 2,
            "refusedByRule": [{ "rule": "no-critical", "artefacts": 2 }],
            "servedUnevaluated": 1,
            "pulledRecently": 1,
            "released": 1,
            "neither": 0
        })
    );
}

#[tokio::test]
async fn refuses_the_preview_to_a_person_who_may_not_set_the_repository_s_policy() {
    let kept = Kept::holding(local(1, "released/app", false));
    let trail = Trail::default();
    let install = Install {
        kept: &kept,
        readable: &[1],
        settable: &[],
        trail: &trail,
    };

    let (status, _) = install.send(Method::GET, RELEASED).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn enforces_policy_on_a_repository_and_accounts_for_it() {
    let kept = Kept::holding(local(1, "released/app", false));
    let trail = Trail::default();
    let install = Install {
        kept: &kept,
        readable: &[1],
        settable: &[1],
        trail: &trail,
    };

    let (status, _) = install.send(Method::PUT, RELEASED).await;

    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(kept.enabled(), ["released/app"]);
    assert_eq!(trail.enabled(), ["released/app"]);
}

#[tokio::test]
async fn refuses_to_enforce_for_a_person_who_may_not_set_the_repository_s_policy() {
    let kept = Kept::holding(local(1, "released/app", false));
    let trail = Trail::default();
    let install = Install {
        kept: &kept,
        readable: &[1],
        settable: &[],
        trail: &trail,
    };

    let (status, problem) = install.send(Method::PUT, RELEASED).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["type"], "urn:vauban:problem:policy-setting-refused");
    assert!(kept.enabled().is_empty());
}

#[tokio::test]
async fn enforcing_a_repository_that_already_enforces_changes_nothing_and_accounts_for_nothing() {
    let kept = Kept::holding(local(1, "released/app", true));
    let trail = Trail::default();
    let install = Install {
        kept: &kept,
        readable: &[1],
        settable: &[1],
        trail: &trail,
    };

    let (status, _) = install.send(Method::PUT, RELEASED).await;

    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(kept.enabled().is_empty());
    assert!(trail.enabled().is_empty());
}

#[tokio::test]
async fn answers_alike_for_a_repository_never_declared_and_one_the_person_may_not_read() {
    let kept = Kept::holding(local(1, "released/app", false));
    let trail = Trail::default();
    let install = Install {
        kept: &kept,
        readable: &[],
        settable: &[1],
        trail: &trail,
    };

    let (unreadable, _) = install.send(Method::PUT, RELEASED).await;
    let (unknown, _) = install
        .send(Method::PUT, "/api/repository-enforcement/never/declared")
        .await;

    assert_eq!(
        (unreadable, unknown),
        (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND)
    );
}
