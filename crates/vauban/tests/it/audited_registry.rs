//! What the registry refuses or removes reaches the audit record, as the identity context keeps it.

use sqlx::PgPool;
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{Action, Caller, PrincipalId, Resource};
use vauban_policy_contract::DenialReference;
use vauban_registry::application::port::AuditTrail;
use vauban_registry::domain::Repository;
use vauban_registry::infrastructure::audit_trail::AuditedTrail;
use vauban_storage::contract::Digest;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT_WRITER: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";

async fn audit_writer() -> PgPool {
    let url =
        std::env::var("VAUBAN_AUDIT_DATABASE_URL").unwrap_or_else(|_| AUDIT_WRITER.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn grants() -> PostgresGrants {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PostgresGrants::new(
        PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts"),
    )
}

/// A principal of its own, granted write on `repository`.
async fn writer(grants: &PostgresGrants, repository: &Repository) -> PrincipalId {
    let actor = PrincipalId::from_uuid(uuid::Uuid::now_v7());
    let resource = Resource::repository(repository.authority().as_uuid());
    grants
        .give(&Grant::new(actor, Action::Write, resource).expect("write can be granted"))
        .await
        .expect("the grant is kept");
    actor
}

/// A principal of its own, granted promote on `repository`.
async fn promoter(grants: &PostgresGrants, repository: &Repository) -> PrincipalId {
    let actor = PrincipalId::from_uuid(uuid::Uuid::now_v7());
    let resource = Resource::repository(repository.authority().as_uuid());
    grants
        .give(&Grant::new(actor, Action::Promote, resource).expect("promote can be granted"))
        .await
        .expect("the grant is kept");
    actor
}

fn released() -> Repository {
    let name = format!("released/{}", uuid::Uuid::now_v7().simple());
    Repository::local(name.parse().unwrap(), Ecosystem::Oci)
}

fn digest() -> Digest {
    format!("sha256:{}", "cd".repeat(32)).parse().unwrap()
}

/// The (actor, action, code, artefact, outcome) recorded against a repository.
async fn recorded_for(
    pool: &PgPool,
    repository: &Repository,
) -> Vec<(uuid::Uuid, String, String, Option<String>, String)> {
    sqlx::query_as(
        "SELECT actor, action, code, artefact, outcome FROM audit_record WHERE repository = $1",
    )
    .bind(repository.id().as_uuid())
    .fetch_all(pool)
    .await
    .expect("the audit writer reads the record")
}

/// The (code, package, tag) recorded against a repository.
async fn named_for(
    pool: &PgPool,
    repository: &Repository,
) -> Vec<(String, Option<String>, Option<String>)> {
    sqlx::query_as("SELECT code, package, tag FROM audit_record WHERE repository = $1")
        .bind(repository.id().as_uuid())
        .fetch_all(pool)
        .await
        .expect("the audit writer reads the record")
}

/// The trail `pool` records into, deciding with `grants`.
fn trail(
    grants: PostgresGrants,
    pool: &PgPool,
) -> AuditedTrail<LocalAuthorisation<PostgresGrants>, PostgresAudit> {
    AuditedTrail::new(
        LocalAuthorisation::new(grants),
        PostgresAudit::new(pool.clone()),
    )
}

/// A principal of its own, granted read on `repository`.
async fn reader(grants: &PostgresGrants, repository: &Repository) -> PrincipalId {
    let actor = PrincipalId::from_uuid(uuid::Uuid::now_v7());
    let resource = Resource::repository(repository.authority().as_uuid());
    grants
        .give(&Grant::new(actor, Action::Read, resource).expect("read can be granted"))
        .await
        .expect("the grant is kept");
    actor
}

/// The refusal each record against a repository names.
async fn refusals_named_for(pool: &PgPool, repository: &Repository) -> Vec<Option<String>> {
    sqlx::query_scalar("SELECT decision_reference FROM audit_record WHERE repository = $1")
        .bind(repository.id().as_uuid())
        .fetch_all(pool)
        .await
        .expect("the audit writer reads the record")
}

#[tokio::test]
async fn a_refused_pull_is_recorded_as_denied_to_its_reader() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let puller = reader(&grants, &repository).await;
    let refusal = DenialReference::new(format!("dn_{}", uuid::Uuid::now_v7().simple()));

    trail(grants, &pool)
        .pull_refused(&Caller::unscoped(puller), &repository, &digest(), &refusal)
        .await;

    assert_eq!(
        recorded_for(&pool, &repository).await,
        [(
            puller.as_uuid(),
            "read".to_owned(),
            "pull_refused".to_owned(),
            Some(digest().to_string()),
            "denied".to_owned()
        )]
    );
}

#[tokio::test]
async fn a_refused_pull_names_its_refusal() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let puller = reader(&grants, &repository).await;
    let refusal = DenialReference::new(format!("dn_{}", uuid::Uuid::now_v7().simple()));

    trail(grants, &pool)
        .pull_refused(&Caller::unscoped(puller), &repository, &digest(), &refusal)
        .await;

    assert_eq!(
        refusals_named_for(&pool, &repository).await,
        [Some(refusal.as_str().to_owned())]
    );
}

#[tokio::test]
async fn a_refused_tag_move_names_the_tag_and_no_package() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let pusher = writer(&grants, &repository).await;

    trail(grants, &pool)
        .tag_move_refused(&Caller::unscoped(pusher), &repository, &digest(), "latest")
        .await;

    assert_eq!(
        named_for(&pool, &repository).await,
        [(
            "tag_move_refused".to_owned(),
            None,
            Some("latest".to_owned())
        )]
    );
}

#[tokio::test]
async fn a_package_tag_set_names_the_package_and_the_tag() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let tagger = writer(&grants, &repository).await;

    trail(grants, &pool)
        .package_tag_set(
            &Caller::unscoped(tagger),
            &repository,
            "@acme/left-pad",
            "next",
            &digest(),
        )
        .await;

    assert_eq!(
        named_for(&pool, &repository).await,
        [(
            "package_tag_set".to_owned(),
            Some("@acme/left-pad".to_owned()),
            Some("next".to_owned())
        )]
    );
}

#[tokio::test]
async fn a_package_tag_removed_names_the_package_and_the_tag() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let tagger = writer(&grants, &repository).await;

    trail(grants, &pool)
        .package_tag_removed(
            &Caller::unscoped(tagger),
            &repository,
            "@acme/left-pad",
            "next",
            &digest(),
        )
        .await;

    assert_eq!(
        named_for(&pool, &repository).await,
        [(
            "package_tag_removed".to_owned(),
            Some("@acme/left-pad".to_owned()),
            Some("next".to_owned())
        )]
    );
}

#[tokio::test]
async fn a_refused_republish_names_the_package_and_no_tag() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let publisher = writer(&grants, &repository).await;

    trail(grants, &pool)
        .package_republish_refused(
            &Caller::unscoped(publisher),
            &repository,
            "@acme/left-pad",
            &digest(),
        )
        .await;

    assert_eq!(
        named_for(&pool, &repository).await,
        [(
            "package_republish_refused".to_owned(),
            Some("@acme/left-pad".to_owned()),
            None
        )]
    );
}

#[tokio::test]
async fn a_deprecation_names_the_package_and_the_version() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let deprecator = writer(&grants, &repository).await;

    trail(grants, &pool)
        .package_deprecated(
            &Caller::unscoped(deprecator),
            &repository,
            "@acme/left-pad",
            "1.0.0",
            &digest(),
        )
        .await;

    let named: (String, Option<String>, Option<String>) =
        sqlx::query_as("SELECT code, package, version FROM audit_record WHERE repository = $1")
            .bind(repository.id().as_uuid())
            .fetch_one(&pool)
            .await
            .expect("the audit writer reads the record");
    assert_eq!(
        named,
        (
            "package_deprecated".to_owned(),
            Some("@acme/left-pad".to_owned()),
            Some("1.0.0".to_owned())
        )
    );
}

#[tokio::test]
async fn a_deleted_manifest_names_neither_package_nor_tag() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let deleter = writer(&grants, &repository).await;

    trail(grants, &pool)
        .manifest_deleted(&Caller::unscoped(deleter), &repository, &digest())
        .await;

    assert_eq!(
        named_for(&pool, &repository).await,
        [("manifest_deleted".to_owned(), None, None)]
    );
}

#[tokio::test]
async fn a_refused_tag_move_is_audited_against_the_pusher_with_its_digest() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let pusher = writer(&grants, &repository).await;
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants),
        PostgresAudit::new(pool.clone()),
    );
    trail
        .tag_move_refused(&Caller::unscoped(pusher), &repository, &digest(), "latest")
        .await;
    assert_eq!(
        recorded_for(&pool, &repository).await,
        [(
            pusher.as_uuid(),
            "write".to_owned(),
            "tag_move_refused".to_owned(),
            Some(digest().to_string()),
            "permitted".to_owned(),
        )]
    );
}

#[tokio::test]
async fn a_deleted_manifest_is_audited_with_its_digest() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let deleter = writer(&grants, &repository).await;
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants),
        PostgresAudit::new(pool.clone()),
    );
    trail
        .manifest_deleted(&Caller::unscoped(deleter), &repository, &digest())
        .await;
    let recorded = recorded_for(&pool, &repository).await;
    assert_eq!(recorded[0].2, "manifest_deleted");
    assert_eq!(recorded[0].3, Some(digest().to_string()));
}

#[tokio::test]
async fn a_refused_republish_is_audited_against_its_publisher_with_the_kept_tarball() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let publisher = writer(&grants, &repository).await;
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants),
        PostgresAudit::new(pool.clone()),
    );

    trail
        .package_republish_refused(
            &Caller::unscoped(publisher),
            &repository,
            "@acme/left-pad",
            &digest(),
        )
        .await;

    let recorded = recorded_for(&pool, &repository).await;
    assert_eq!(
        (recorded[0].0, recorded[0].2.as_str(), recorded[0].3.clone()),
        (
            publisher.as_uuid(),
            "package_republish_refused",
            Some(digest().to_string())
        )
    );
}

#[tokio::test]
async fn a_package_tag_set_is_audited_against_its_setter_with_the_tagged_tarball() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let tagger = writer(&grants, &repository).await;
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants),
        PostgresAudit::new(pool.clone()),
    );

    trail
        .package_tag_set(
            &Caller::unscoped(tagger),
            &repository,
            "@acme/left-pad",
            "next",
            &digest(),
        )
        .await;

    let recorded = recorded_for(&pool, &repository).await;
    assert_eq!(
        (recorded[0].0, recorded[0].2.as_str(), recorded[0].3.clone()),
        (
            tagger.as_uuid(),
            "package_tag_set",
            Some(digest().to_string())
        )
    );
}

#[tokio::test]
async fn a_package_tag_removed_is_audited_with_the_tarball_it_left() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let tagger = writer(&grants, &repository).await;
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants),
        PostgresAudit::new(pool.clone()),
    );

    trail
        .package_tag_removed(
            &Caller::unscoped(tagger),
            &repository,
            "@acme/left-pad",
            "next",
            &digest(),
        )
        .await;

    let recorded = recorded_for(&pool, &repository).await;
    assert_eq!(
        (recorded[0].2.as_str(), recorded[0].3.clone()),
        ("package_tag_removed", Some(digest().to_string()))
    );
}

#[tokio::test]
async fn an_expired_manifest_is_audited_as_vauban_itself_permitted_by_rule() {
    let pool = audit_writer().await;
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants().await),
        PostgresAudit::new(pool.clone()),
    );
    let repository = released();
    trail.manifest_expired(&repository, &digest()).await;
    let recorded = recorded_for(&pool, &repository).await;
    assert_eq!(recorded[0].0, uuid::Uuid::max());
    assert_eq!(recorded[0].4, "permitted");
    assert_eq!(recorded[0].2, "manifest_expired");
    assert_eq!(recorded[0].3, Some(digest().to_string()));
}

#[tokio::test]
async fn an_event_by_someone_who_may_not_write_is_audited_as_denied() {
    let pool = audit_writer().await;
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants().await),
        PostgresAudit::new(pool.clone()),
    );
    let repository = released();
    let stranger = PrincipalId::from_uuid(uuid::Uuid::now_v7());
    trail
        .manifest_deleted(&Caller::unscoped(stranger), &repository, &digest())
        .await;
    let recorded = recorded_for(&pool, &repository).await;
    assert_eq!(recorded[0].4, "denied");
}

#[tokio::test]
async fn a_deleted_manifest_is_audited_with_the_token_its_deleter_presented() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let deleter = writer(&grants, &repository).await;
    let token = uuid::Uuid::now_v7();
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants),
        PostgresAudit::new(pool.clone()),
    );

    trail
        .manifest_deleted(
            &Caller::unscoped(deleter).through(token),
            &repository,
            &digest(),
        )
        .await;

    let recorded: Vec<Option<uuid::Uuid>> =
        sqlx::query_scalar("SELECT token FROM audit_record WHERE repository = $1")
            .bind(repository.id().as_uuid())
            .fetch_all(&pool)
            .await
            .expect("the audit writer reads the record");
    assert_eq!(recorded, [Some(token)]);
}

#[tokio::test]
async fn a_promotion_is_audited_against_the_promoter_s_promote_decision() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let target = released();
    let actor = promoter(&grants, &target).await;
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants),
        PostgresAudit::new(pool.clone()),
    );
    trail
        .promoted(&Caller::unscoped(actor), &target, &digest())
        .await;
    assert_eq!(
        recorded_for(&pool, &target).await,
        [(
            actor.as_uuid(),
            "promote".to_owned(),
            "promoted".to_owned(),
            Some(digest().to_string()),
            "permitted".to_owned(),
        )]
    );
}

#[tokio::test]
async fn a_refused_promotion_is_audited_against_the_promoter_s_promote_decision() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let target = released();
    let actor = promoter(&grants, &target).await;
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants),
        PostgresAudit::new(pool.clone()),
    );
    trail
        .promotion_refused(&Caller::unscoped(actor), &target, &digest())
        .await;
    assert_eq!(
        recorded_for(&pool, &target).await,
        [(
            actor.as_uuid(),
            "promote".to_owned(),
            "promotion_refused".to_owned(),
            Some(digest().to_string()),
            "permitted".to_owned(),
        )]
    );
}

#[tokio::test]
async fn enforcing_policy_on_a_repository_is_audited_against_who_set_it() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let setter = PrincipalId::from_uuid(uuid::Uuid::now_v7());
    let resource = Resource::repository(repository.authority().as_uuid());
    grants
        .give(&Grant::new(setter, Action::SetPolicy, resource).expect("policy can be granted"))
        .await
        .expect("the grant is kept");
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants),
        PostgresAudit::new(pool.clone()),
    );
    trail
        .enforcement_enabled(&Caller::unscoped(setter), &repository)
        .await;
    assert_eq!(
        recorded_for(&pool, &repository).await,
        [(
            setter.as_uuid(),
            "set_policy".to_owned(),
            "enforcement_enabled".to_owned(),
            None,
            "permitted".to_owned(),
        )]
    );
}

#[tokio::test]
async fn stopping_enforcement_on_a_repository_is_audited_against_who_set_it() {
    let pool = audit_writer().await;
    let grants = grants().await;
    let repository = released();
    let setter = PrincipalId::from_uuid(uuid::Uuid::now_v7());
    let resource = Resource::repository(repository.authority().as_uuid());
    grants
        .give(&Grant::new(setter, Action::SetPolicy, resource).expect("policy can be granted"))
        .await
        .expect("the grant is kept");
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants),
        PostgresAudit::new(pool.clone()),
    );
    trail
        .enforcement_disabled(&Caller::unscoped(setter), &repository)
        .await;
    assert_eq!(
        recorded_for(&pool, &repository).await,
        [(
            setter.as_uuid(),
            "set_policy".to_owned(),
            "enforcement_disabled".to_owned(),
            None,
            "permitted".to_owned(),
        )]
    );
}

#[tokio::test]
async fn enforcement_declared_in_configuration_is_audited_against_the_system() {
    let pool = audit_writer().await;
    let repository = released();
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants().await),
        PostgresAudit::new(pool.clone()),
    );
    trail.enforcement_declared(&repository, true).await;
    assert_eq!(
        recorded_for(&pool, &repository).await,
        [(
            uuid::Uuid::max(),
            "set_policy".to_owned(),
            "enforcement_enabled".to_owned(),
            None,
            "permitted".to_owned(),
        )]
    );
}

#[tokio::test]
async fn a_repository_below_a_remote_declared_itself_is_audited_against_the_system() {
    let pool = audit_writer().await;
    let repository = released();
    trail(grants().await, &pool)
        .declared_itself(&repository)
        .await;
    assert_eq!(
        recorded_for(&pool, &repository).await,
        [(
            uuid::Uuid::max(),
            "set_policy".to_owned(),
            "repository_declared_itself".to_owned(),
            None,
            "permitted".to_owned(),
        )]
    );
}

#[tokio::test]
async fn retiring_a_repository_no_longer_declared_is_audited_against_the_system() {
    let pool = audit_writer().await;
    let repository = released();
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants().await),
        PostgresAudit::new(pool.clone()),
    );
    trail.retirement_declared(&repository, true).await;
    assert_eq!(
        recorded_for(&pool, &repository).await,
        [(
            uuid::Uuid::max(),
            "set_policy".to_owned(),
            "repository_retired".to_owned(),
            None,
            "permitted".to_owned(),
        )]
    );
}

#[tokio::test]
async fn pointing_a_remote_at_another_upstream_is_audited_against_the_system() {
    let pool = audit_writer().await;
    let repository = released();
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants().await),
        PostgresAudit::new(pool.clone()),
    );
    trail
        .upstream_declared(&repository, &"ghcr.io".parse().expect("an upstream"))
        .await;
    assert_eq!(
        recorded_for(&pool, &repository).await,
        [(
            uuid::Uuid::max(),
            "set_policy".to_owned(),
            "upstream_changed".to_owned(),
            None,
            "permitted".to_owned(),
        )]
    );
}

#[tokio::test]
async fn giving_a_virtual_repository_other_members_is_audited_against_the_system() {
    let pool = audit_writer().await;
    let repository = released();
    let trail = AuditedTrail::new(
        LocalAuthorisation::new(grants().await),
        PostgresAudit::new(pool.clone()),
    );
    trail
        .members_declared(&repository, &["ghcr".parse().expect("a member")])
        .await;
    assert_eq!(
        recorded_for(&pool, &repository).await,
        [(
            uuid::Uuid::max(),
            "set_policy".to_owned(),
            "members_changed".to_owned(),
            None,
            "permitted".to_owned(),
        )]
    );
}
