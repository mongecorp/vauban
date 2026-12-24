//! `/api/repositories`: the repositories a person may read, flat and filtered, and one
//! repository's settings.

use std::collections::HashMap;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_registry::application::port::{
    PolicySetting, ReadingError, Repositories, RepositoriesError, RepositoryReading,
    RepositoryUsage, UsageError,
};
use vauban_registry::domain::Upstream;
use vauban_registry::domain::{
    Repository, RepositoryId, RepositoryKind, RepositoryName, RepositoryRules, UpstreamOutcome,
    UpstreamStanding,
};
use vauban_registry::infrastructure::http::{RepositoriesApi, repositories_router};

const SESSION: &str = "vauban_session=a-live-session";

fn alice() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(7))
}

fn name(text: &str) -> RepositoryName {
    text.parse().expect("a repository name")
}

fn id(n: u128) -> RepositoryId {
    RepositoryId::from_uuid(Uuid::from_u128(n))
}

fn local(n: u128, text: &str) -> Repository {
    Repository::restore(
        id(n),
        name(text),
        RepositoryKind::Local,
        Ecosystem::Oci,
        false,
        None,
        Vec::new(),
    )
}

fn npm(n: u128, text: &str) -> Repository {
    Repository::restore(
        id(n),
        name(text),
        RepositoryKind::Local,
        Ecosystem::Npm,
        false,
        None,
        Vec::new(),
    )
}

fn maven(n: u128, text: &str) -> Repository {
    Repository::restore(
        id(n),
        name(text),
        RepositoryKind::Local,
        Ecosystem::Maven,
        false,
        None,
        Vec::new(),
    )
}

fn enforced(n: u128, text: &str) -> Repository {
    Repository::restore(
        id(n),
        name(text),
        RepositoryKind::Local,
        Ecosystem::Oci,
        true,
        None,
        Vec::new(),
    )
}

fn remote(n: u128, text: &str) -> Repository {
    Repository::restore(
        id(n),
        name(text),
        RepositoryKind::Remote,
        Ecosystem::Oci,
        false,
        Some("registry-1.docker.io/library".parse().expect("an upstream")),
        Vec::new(),
    )
}

fn virtual_over(n: u128, text: &str, members: &[&str]) -> Repository {
    Repository::restore(
        id(n),
        name(text),
        RepositoryKind::Virtual,
        Ecosystem::Oci,
        false,
        None,
        members.iter().map(|member| name(member)).collect(),
    )
}

/// The repositories kept, in the order given.
struct Kept(Vec<Repository>);

impl Repositories for Kept {
    async fn create(&self, _: &Repository) -> Result<(), RepositoriesError> {
        unreachable!("listing creates nothing")
    }

    async fn find(&self, wanted: &RepositoryName) -> Result<Option<Repository>, RepositoriesError> {
        Ok(self.0.iter().find(|kept| kept.name() == wanted).cloned())
    }

    async fn retained(&self) -> Result<Vec<Repository>, RepositoriesError> {
        unreachable!("listing applies no retention")
    }

    async fn set_rules(
        &self,
        _: &RepositoryName,
        _: RepositoryRules,
    ) -> Result<(), RepositoriesError> {
        unreachable!("listing changes no rule")
    }

    async fn listed(&self) -> Result<Vec<Repository>, RepositoriesError> {
        Ok(self.0.clone())
    }

    async fn record_upstream(
        &self,
        _: RepositoryId,
        _: UpstreamOutcome,
    ) -> Result<(), RepositoriesError> {
        unreachable!("listing records no upstream outcome")
    }

    /// Every upstream failed when last asked, on the first of December.
    async fn upstream_standing(
        &self,
        _: RepositoryId,
    ) -> Result<UpstreamStanding, RepositoriesError> {
        Ok(UpstreamStanding::ServingFromCache {
            since: datetime!(2026-12-01 09:00 UTC),
        })
    }

    async fn upstream_standings(
        &self,
    ) -> Result<HashMap<RepositoryId, UpstreamStanding>, RepositoriesError> {
        let mut standings = HashMap::new();
        for kept in self
            .0
            .iter()
            .filter(|kept| kept.kind() == RepositoryKind::Remote)
        {
            standings.insert(kept.id(), self.upstream_standing(kept.id()).await?);
        }
        Ok(standings)
    }

    async fn enable_enforcement(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("listing enforces nothing")
    }

    async fn disable_enforcement(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("listing enforces nothing")
    }

    async fn retire(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("nothing is retired here")
    }

    async fn unretire(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("nothing is retired here")
    }

    async fn declare_itself(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("nothing is declared here")
    }

    async fn set_upstream(
        &self,
        _: &RepositoryName,
        _: &Upstream,
    ) -> Result<(), RepositoriesError> {
        unreachable!("no upstream is declared here")
    }

    async fn set_members(
        &self,
        _: &RepositoryName,
        _: &[RepositoryName],
    ) -> Result<(), RepositoriesError> {
        unreachable!("no members are declared here")
    }
}

/// The caller may read the repositories given, and nothing else.
struct Readable(Vec<RepositoryId>);

impl RepositoryReading for Readable {
    async fn readable(&self, _: &Caller) -> Result<Vec<RepositoryId>, ReadingError> {
        Ok(self.0.clone())
    }

    async fn may_read(&self, _: &Caller, authority: RepositoryId) -> Result<bool, ReadingError> {
        Ok(self.0.contains(&authority))
    }
}

/// The caller may set the policy of the repositories given, and of nothing else.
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

/// Every repository holds the same bytes.
struct Holding(u64);

impl RepositoryUsage for Holding {
    async fn usage(&self, _: &RepositoryName) -> Result<u64, UsageError> {
        Ok(self.0)
    }
}

/// A live session names `alice` when the request carries [`SESSION`].
struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION).then(|| Caller::unscoped(alice())))
    }
}

async fn get(
    kept: Vec<Repository>,
    readable: &[u128],
    uri: &str,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    get_settable(kept, readable, &[], uri, cookie).await
}

/// As [`get`], by a person who may also set the policy of the repositories `settable` names.
async fn get_settable(
    kept: Vec<Repository>,
    readable: &[u128],
    settable: &[u128],
    uri: &str,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    let readable = Readable(readable.iter().map(|n| id(*n)).collect());
    let settable = Settable(settable.iter().map(|n| id(*n)).collect());
    let router = repositories_router(RepositoriesApi::new(
        Kept(kept),
        readable,
        settable,
        Holding(4096),
        Session,
    ));
    let mut request = Request::builder().uri(uri);
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    let response = router
        .oneshot(request.body(Body::empty()).expect("a request"))
        .await
        .expect("a response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn names(listed: &Value) -> Vec<&str> {
    listed["repositories"]
        .as_array()
        .expect("a list of repositories")
        .iter()
        .map(|repository| repository["name"].as_str().expect("a name"))
        .collect()
}

#[tokio::test]
async fn a_person_is_listed_only_the_repositories_they_may_read() {
    let kept = vec![local(1, "team-a/api"), local(2, "team-b/api")];

    let (status, listed) = get(kept, &[1], "/api/repositories", Some(SESSION)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(names(&listed), ["team-a/api"]);
}

#[tokio::test]
async fn the_list_is_filtered_by_kind() {
    let kept = vec![local(1, "released/app"), remote(2, "dockerhub")];

    let (_, listed) = get(
        kept,
        &[1, 2],
        "/api/repositories?kind=remote",
        Some(SESSION),
    )
    .await;

    assert_eq!(names(&listed), ["dockerhub"]);
}

#[tokio::test]
async fn names_each_filter_it_refuses_beside_one_it_knows() {
    let (status, refused) = get(
        vec![local(1, "released/app")],
        &[1],
        "/api/repositories?kind=cloud&ecosystem=oci&enforcement=sometimes",
        Some(SESSION),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        refused["type"],
        "urn:vauban:problem:repository-filter-invalid"
    );
    assert_eq!(refused["filters"], json!(["kind", "enforcement"]));
}

#[tokio::test]
async fn a_remote_in_the_list_names_its_upstream_and_whether_it_answered() {
    let (_, listed) = get(
        vec![remote(1, "dockerhub")],
        &[1],
        "/api/repositories",
        Some(SESSION),
    )
    .await;

    let dockerhub = &listed["repositories"][0];
    assert_eq!(
        (&dockerhub["upstream"], &dockerhub["upstreamStanding"]),
        (
            &json!("https://registry-1.docker.io/library"),
            &json!({ "kind": "servingFromCache", "since": "2026-12-01T09:00:00Z" })
        )
    );
}

#[tokio::test]
async fn a_virtual_repository_in_the_list_names_its_members_locals_before_remotes() {
    let kept = vec![
        virtual_over(1, "all", &["dockerhub", "released/app"]),
        remote(2, "dockerhub"),
        local(3, "released/app"),
    ];

    let (_, listed) = get(kept, &[1, 2, 3], "/api/repositories", Some(SESSION)).await;

    assert_eq!(
        listed["repositories"][0]["resolutionOrder"],
        json!(["released/app", "dockerhub"])
    );
}

#[tokio::test]
async fn a_virtual_repository_in_the_list_names_only_the_members_its_reader_may_read() {
    let kept = vec![
        virtual_over(1, "all", &["dockerhub", "released/app", "team-b/app"]),
        remote(2, "dockerhub"),
        local(3, "released/app"),
        local(4, "team-b/app"),
    ];

    let (_, listed) = get(kept, &[1, 2], "/api/repositories", Some(SESSION)).await;

    assert_eq!(
        listed["repositories"][0]["resolutionOrder"],
        json!(["dockerhub"])
    );
}

#[tokio::test]
async fn a_virtual_repository_in_the_list_says_how_many_members_it_leaves_out() {
    let kept = vec![
        virtual_over(1, "all", &["dockerhub", "released/app", "team-b/app"]),
        remote(2, "dockerhub"),
        local(3, "released/app"),
        local(4, "team-b/app"),
    ];

    let (_, listed) = get(kept, &[1, 2], "/api/repositories", Some(SESSION)).await;

    assert_eq!(listed["repositories"][0]["withheldMembers"], 2);
}

#[tokio::test]
async fn a_virtual_repository_in_the_list_leaves_out_no_member_from_who_may_read_them_all() {
    let kept = vec![
        virtual_over(1, "all", &["dockerhub", "released/app"]),
        remote(2, "dockerhub"),
        local(3, "released/app"),
    ];

    let (_, listed) = get(kept, &[1, 2, 3], "/api/repositories", Some(SESSION)).await;

    assert_eq!(listed["repositories"][0]["withheldMembers"], 0);
}

#[tokio::test]
async fn a_remote_kept_with_credentials_in_its_address_is_listed_without_them() {
    let kept = Repository::restore(
        id(1),
        name("dockerhub"),
        RepositoryKind::Remote,
        Ecosystem::Oci,
        false,
        Some(
            "https://robot:hunter2@registry.example/library"
                .parse()
                .expect("an upstream"),
        ),
        Vec::new(),
    );

    let (_, page) = get(vec![kept], &[1], "/api/repositories", Some(SESSION)).await;

    assert_eq!(
        page["repositories"][0]["upstream"],
        "https://registry.example/library"
    );
}

#[tokio::test]
async fn a_local_repository_in_the_list_names_no_upstream_and_no_member() {
    let (_, listed) = get(
        vec![local(1, "released/app")],
        &[1],
        "/api/repositories",
        Some(SESSION),
    )
    .await;

    let released = &listed["repositories"][0];
    assert_eq!(
        (
            released.get("upstream"),
            released.get("upstreamStanding"),
            &released["resolutionOrder"]
        ),
        (None, None, &json!([]))
    );
}

#[tokio::test]
async fn the_list_is_filtered_by_ecosystem() {
    let kept = vec![local(1, "released/app")];

    let (_, listed) = get(kept, &[1], "/api/repositories?ecosystem=oci", Some(SESSION)).await;

    assert_eq!(names(&listed), ["released/app"]);
}

#[tokio::test]
async fn the_list_is_filtered_by_the_npm_ecosystem() {
    let kept = vec![local(1, "released/app"), npm(2, "team/js")];

    let (_, listed) = get(
        kept,
        &[1, 2],
        "/api/repositories?ecosystem=npm",
        Some(SESSION),
    )
    .await;

    assert_eq!(names(&listed), ["team/js"]);
}

#[tokio::test]
async fn an_npm_repository_s_settings_name_its_ecosystem() {
    let (_, repository) = get(
        vec![npm(1, "team/js")],
        &[1],
        "/api/repositories/team/js",
        Some(SESSION),
    )
    .await;

    assert_eq!(repository["ecosystem"], "npm");
}

#[tokio::test]
async fn a_maven_repository_s_settings_name_its_ecosystem() {
    let (_, repository) = get(
        vec![maven(1, "team/java")],
        &[1],
        "/api/repositories/team/java",
        Some(SESSION),
    )
    .await;

    assert_eq!(repository["ecosystem"], "maven");
}

#[tokio::test]
async fn the_list_is_filtered_by_enforcement() {
    let kept = vec![local(1, "staging/app"), enforced(2, "released/app")];

    let (_, listed) = get(
        kept,
        &[1, 2],
        "/api/repositories?enforcement=enabled",
        Some(SESSION),
    )
    .await;

    assert_eq!(names(&listed), ["released/app"]);
}

#[tokio::test]
async fn the_list_is_filtered_by_name_prefix() {
    let kept = vec![local(1, "released/team-a"), local(2, "staging/team-a")];

    let (_, listed) = get(
        kept,
        &[1, 2],
        "/api/repositories?prefix=released/",
        Some(SESSION),
    )
    .await;

    assert_eq!(names(&listed), ["released/team-a"]);
}

#[tokio::test]
async fn each_listed_repository_links_to_its_settings() {
    let (_, listed) = get(
        vec![local(1, "team-a/api")],
        &[1],
        "/api/repositories",
        Some(SESSION),
    )
    .await;

    assert_eq!(
        listed["repositories"][0]["links"]["self"],
        json!({ "method": "GET", "href": "/api/repositories/team-a/api" })
    );
}

#[tokio::test]
async fn without_a_session_no_repository_is_listed() {
    let (status, problem) = get(
        vec![local(1, "team-a/api")],
        &[1],
        "/api/repositories",
        None,
    )
    .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(problem["type"], "urn:vauban:problem:session-required");
}

#[tokio::test]
async fn a_repository_s_settings_name_its_enforcement_retention_immutability_and_quota() {
    let kept = enforced(1, "released/app").with_rules(RepositoryRules {
        is_immutable: true,
        keep_days: Some(30),
        keep_last: Some(5),
        quota: Some(1 << 30),
        enforcement: None,
    });

    let (status, repository) = get(
        vec![kept],
        &[1],
        "/api/repositories/released/app",
        Some(SESSION),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(repository["isEnforcementEnabled"], true);
    assert_eq!(repository["isImmutable"], true);
    assert_eq!(
        repository["retention"],
        json!({ "keepDays": 30, "keepLast": 5 })
    );
    assert_eq!(
        repository["quota"],
        json!({ "limitBytes": 1 << 30, "usedBytes": 4096 })
    );
}

#[tokio::test]
async fn a_remote_repository_s_settings_name_its_upstream() {
    let (_, repository) = get(
        vec![remote(1, "dockerhub")],
        &[1],
        "/api/repositories/dockerhub",
        Some(SESSION),
    )
    .await;

    assert_eq!(
        repository["upstream"],
        "https://registry-1.docker.io/library"
    );
}

#[tokio::test]
async fn a_remote_kept_with_credentials_in_its_address_is_shown_without_them() {
    let kept = Repository::restore(
        id(1),
        name("dockerhub"),
        RepositoryKind::Remote,
        Ecosystem::Oci,
        false,
        Some(
            "https://robot:hunter2@registry.example/library"
                .parse()
                .expect("an upstream"),
        ),
        Vec::new(),
    );

    let (_, repository) = get(
        vec![kept],
        &[1],
        "/api/repositories/dockerhub",
        Some(SESSION),
    )
    .await;

    assert_eq!(repository["upstream"], "https://registry.example/library");
}

#[tokio::test]
async fn a_virtual_repository_s_settings_list_its_members_locals_before_remotes() {
    let kept = vec![
        virtual_over(1, "all", &["dockerhub", "released/app"]),
        remote(2, "dockerhub"),
        local(3, "released/app"),
    ];

    let (_, repository) = get(kept, &[1, 2, 3], "/api/repositories/all", Some(SESSION)).await;

    assert_eq!(
        repository["resolutionOrder"],
        json!(["released/app", "dockerhub"])
    );
}

#[tokio::test]
async fn a_virtual_repository_s_settings_name_only_the_members_its_reader_may_read() {
    let kept = vec![
        virtual_over(1, "all", &["dockerhub", "released/app", "team-b/app"]),
        remote(2, "dockerhub"),
        local(3, "released/app"),
        local(4, "team-b/app"),
    ];

    let (_, repository) = get(kept, &[1, 3, 2], "/api/repositories/all", Some(SESSION)).await;

    assert_eq!(
        repository["resolutionOrder"],
        json!(["released/app", "dockerhub"])
    );
}

#[tokio::test]
async fn a_virtual_repository_s_settings_say_how_many_members_they_leave_out() {
    let kept = vec![
        virtual_over(1, "all", &["dockerhub", "released/app", "team-b/app"]),
        remote(2, "dockerhub"),
        local(3, "released/app"),
        local(4, "team-b/app"),
    ];

    let (_, repository) = get(kept, &[1, 2, 3], "/api/repositories/all", Some(SESSION)).await;

    assert_eq!(repository["withheldMembers"], 1);
}

#[tokio::test]
async fn a_repository_the_caller_may_not_read_is_as_unknown_as_one_never_declared() {
    let kept = vec![local(1, "team-b/api")];

    let (hidden, hidden_problem) =
        get(kept, &[], "/api/repositories/team-b/api", Some(SESSION)).await;
    let (missing, missing_problem) =
        get(Vec::new(), &[], "/api/repositories/nowhere", Some(SESSION)).await;

    assert_eq!((hidden, &hidden_problem), (missing, &missing_problem));
    assert_eq!(hidden, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_repository_offers_its_enforcement_preview_and_enabling_to_who_may_set_its_policy() {
    let kept = vec![local(1, "released/app")];

    let (_, repository) = get_settable(
        kept,
        &[1],
        &[1],
        "/api/repositories/released/app",
        Some(SESSION),
    )
    .await;

    assert_eq!(
        (
            &repository["links"]["enforcementImpact"],
            &repository["links"]["enableEnforcement"]
        ),
        (
            &json!({ "method": "GET", "href": "/api/repository-enforcement/released/app" }),
            &json!({ "method": "PUT", "href": "/api/repository-enforcement/released/app" })
        )
    );
}

#[tokio::test]
async fn a_repository_offers_adjusting_the_policy_beside_enabling_its_enforcement() {
    let kept = vec![local(1, "released/app")];

    let (_, repository) = get_settable(
        kept,
        &[1],
        &[1],
        "/api/repositories/released/app",
        Some(SESSION),
    )
    .await;

    assert_eq!(
        repository["links"]["adjustPolicy"],
        json!({ "method": "GET", "href": "/api/policy" })
    );
}

#[tokio::test]
async fn a_repository_offers_no_adjusting_of_the_policy_to_who_may_not_set_its_policy() {
    let kept = vec![local(1, "released/app")];

    let (_, repository) = get(kept, &[1], "/api/repositories/released/app", Some(SESSION)).await;

    assert_eq!(repository["links"].get("adjustPolicy"), None);
}

#[tokio::test]
async fn a_repository_offers_no_enabling_to_who_may_not_set_its_policy() {
    let kept = vec![local(1, "released/app")];

    let (_, repository) = get(kept, &[1], "/api/repositories/released/app", Some(SESSION)).await;

    assert_eq!(
        (
            repository["links"].get("enforcementImpact"),
            repository["links"].get("enableEnforcement")
        ),
        (None, None)
    );
}

#[tokio::test]
async fn a_repository_that_enforces_offers_no_enabling() {
    let kept = vec![enforced(1, "released/app")];

    let (_, repository) = get_settable(
        kept,
        &[1],
        &[1],
        "/api/repositories/released/app",
        Some(SESSION),
    )
    .await;

    assert_eq!(
        (
            repository["links"].get("enforcementImpact"),
            repository["links"].get("enableEnforcement")
        ),
        (None, None)
    );
}

#[tokio::test]
async fn a_remote_says_since_when_it_serves_from_cache_when_its_upstream_failed_last() {
    let kept = vec![remote(1, "dockerhub")];

    let (_, repository) = get(kept, &[1], "/api/repositories/dockerhub", Some(SESSION)).await;

    assert_eq!(
        repository["upstreamStanding"],
        json!({ "kind": "servingFromCache", "since": "2026-12-01T09:00:00Z" })
    );
}

#[tokio::test]
async fn a_local_repository_has_no_upstream_standing() {
    let kept = vec![local(1, "released/app")];

    let (_, repository) = get(kept, &[1], "/api/repositories/released/app", Some(SESSION)).await;

    assert_eq!(repository.get("upstreamStanding"), None);
}

#[tokio::test]
async fn a_repository_leads_to_the_policy_rules_it_inherits() {
    let kept = vec![local(1, "released/app")];

    let (_, repository) = get(kept, &[1], "/api/repositories/released/app", Some(SESSION)).await;

    assert_eq!(
        repository["links"]["inheritedRules"],
        json!({ "method": "GET", "href": "/api/policy/repositories/released/app" })
    );
}

#[tokio::test]
async fn a_repository_that_enforces_offers_to_stop_to_who_may_set_its_policy() {
    let kept = vec![enforced(1, "released/app")];

    let (_, repository) = get_settable(
        kept,
        &[1],
        &[1],
        "/api/repositories/released/app",
        Some(SESSION),
    )
    .await;

    assert_eq!(
        repository["links"]["disableEnforcement"],
        json!({ "method": "DELETE", "href": "/api/repository-enforcement/released/app" })
    );
}

#[tokio::test]
async fn a_repository_that_enforces_offers_no_stopping_to_who_may_not_set_its_policy() {
    let kept = vec![enforced(1, "released/app")];

    let (_, repository) = get(kept, &[1], "/api/repositories/released/app", Some(SESSION)).await;

    assert_eq!(repository["links"].get("disableEnforcement"), None);
}

#[tokio::test]
async fn a_repository_whose_configuration_names_its_enforcement_offers_no_switch_and_says_so() {
    let kept = vec![enforced(1, "released/app").with_rules(RepositoryRules {
        enforcement: Some(true),
        ..RepositoryRules::default()
    })];

    let (_, repository) = get_settable(
        kept,
        &[1],
        &[1],
        "/api/repositories/released/app",
        Some(SESSION),
    )
    .await;

    assert_eq!(
        (
            &repository["isEnforcementDeclared"],
            repository["links"].get("enableEnforcement"),
            repository["links"].get("disableEnforcement")
        ),
        (&json!(true), None, None)
    );
}

#[tokio::test]
async fn a_repository_says_switching_its_enforcement_needs_set_policy_to_who_may_not_set_its_policy()
 {
    let kept = vec![local(1, "released/app")];

    let (_, repository) = get(kept, &[1], "/api/repositories/released/app", Some(SESSION)).await;

    assert_eq!(repository["enforcementSwitchNeeds"], json!("set-policy"));
}

#[tokio::test]
async fn a_repository_says_nothing_is_needed_to_who_may_set_its_policy() {
    let kept = vec![local(1, "released/app")];

    let (_, repository) = get_settable(
        kept,
        &[1],
        &[1],
        "/api/repositories/released/app",
        Some(SESSION),
    )
    .await;

    assert_eq!(repository.get("enforcementSwitchNeeds"), None);
}

#[tokio::test]
async fn a_repository_whose_configuration_names_its_enforcement_needs_no_permission_to_switch_it() {
    let kept = vec![enforced(1, "released/app").with_rules(RepositoryRules {
        enforcement: Some(true),
        ..RepositoryRules::default()
    })];

    let (_, repository) = get(kept, &[1], "/api/repositories/released/app", Some(SESSION)).await;

    assert_eq!(repository.get("enforcementSwitchNeeds"), None);
}

#[tokio::test]
async fn a_repository_no_longer_declared_reads_as_retired() {
    let kept = vec![local(1, "team/old").with_retirement(true)];

    let (_, repository) = get(kept, &[1], "/api/repositories/team/old", Some(SESSION)).await;

    assert_eq!(repository["isRetired"], true);
}

#[tokio::test]
async fn a_declared_repository_reads_as_in_service() {
    let kept = vec![local(1, "team/app")];

    let (_, repository) = get(kept, &[1], "/api/repositories/team/app", Some(SESSION)).await;

    assert_eq!(repository["isRetired"], false);
}

#[tokio::test]
async fn a_repository_no_longer_declared_is_listed_as_retired() {
    let kept = vec![local(1, "team/old").with_retirement(true)];

    let (_, listed) = get(kept, &[1], "/api/repositories", Some(SESSION)).await;

    assert_eq!(listed["repositories"][0]["isRetired"], true);
}
