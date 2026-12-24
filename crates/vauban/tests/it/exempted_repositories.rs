//! A rule disabled for a declared repository judges nothing reached under it: a remote of a whole
//! registry holds each image in a repository below it, and a virtual one serves it under its own name.

use time::OffsetDateTime;
use uuid::Uuid;
use vauban_identity::application::{Holder, declare_repository_grants};
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};
use vauban_identity_contract::{Action, Resource};
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::own_sigstore::OwnSigstore;
use crate::signed_upstream::{IMAGE, MIRROR, Mirroring, Upstream};

const VIRTUAL: &str = "all";

/// [`MIRROR`], a remote of a whole registry holding one unsigned image, `app`, where a signature is
/// required except in `exempted`.
pub async fn requiring_a_signature_except_in(exempted: &[&str]) -> Mirroring {
    let (upstream, _) = Upstream::holding_an_image();
    let mirroring = Mirroring::of(upstream, &OwnSigstore::new()).await;
    of_the_whole_upstream(&mirroring).await;
    let pool = mirroring.registry.database.pool().await;
    let signed = AuthoredRule {
        id: "signed".to_owned(),
        author: "operator".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: exempted.iter().map(|name| (*name).to_owned()).collect(),
        rule: Rule::SignatureRequired,
    };
    let policies = PostgresPolicies::new(pool);
    let version = policies.current_version().await.expect("a policy is kept");
    policies
        .supersede(version, &Policy::new(vec![signed]).expect("one rule"))
        .await
        .expect("the policy is kept");
    mirroring
}

/// Makes [`MIRROR`] a remote of the whole upstream, and not of its one image.
pub async fn of_the_whole_upstream(mirroring: &Mirroring) {
    sqlx::query("UPDATE repository SET upstream = replace(upstream, '/app', '') WHERE name = $1")
        .bind(MIRROR)
        .execute(&mirroring.registry.database.pool().await)
        .await
        .expect("the remote is of the whole upstream");
}

/// Declares [`VIRTUAL`] over [`MIRROR`], enforcing policy too.
async fn grouped(mirroring: &Mirroring) {
    let pool = mirroring.registry.database.pool().await;
    let group = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO repository
           (id, name, kind, ecosystem, is_immutable, members, is_enforcement_enabled)
         VALUES ($1, $2, 'virtual', 'oci', false, $3, true)",
    )
    .bind(group)
    .bind(VIRTUAL)
    .bind(vec![MIRROR])
    .execute(&pool)
    .await
    .expect("the virtual repository is kept");
    declare_repository_grants(
        &PostgresPrincipals::new(pool.clone()),
        &PostgresGrants::new(pool),
        Resource::repository(group),
        &[(Action::Read, Holder::Named("holder".to_owned()))],
    )
    .await
    .expect("the grants are declared");
}

/// What a pull of the image through `declared` is answered.
fn pulled_through(mirroring: &Mirroring, declared: &str) -> (u16, String) {
    let path = format!("/v2/{declared}/app/manifests/1.0");
    let answer = mirroring.registry.asks("GET", &path, IMAGE, b"");
    (answer.status, answer.body)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_image_is_pulled_through_a_remote_the_rule_is_disabled_for() {
    let mirroring = requiring_a_signature_except_in(&[MIRROR]).await;

    let (status, body) = pulled_through(&mirroring, MIRROR);

    assert_eq!(status, 200, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_image_is_pulled_through_a_virtual_repository_the_rule_is_disabled_for() {
    let mirroring = requiring_a_signature_except_in(&[MIRROR, VIRTUAL]).await;
    grouped(&mirroring).await;

    let (status, body) = pulled_through(&mirroring, VIRTUAL);

    assert_eq!(status, 200, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_image_is_refused_through_a_virtual_repository_whose_member_requires_one() {
    let mirroring = requiring_a_signature_except_in(&[VIRTUAL]).await;
    grouped(&mirroring).await;

    let (status, body) = pulled_through(&mirroring, VIRTUAL);

    assert_eq!(status, 403, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_image_is_pulled_where_the_rule_is_disabled_for_it_alone() {
    let mirroring = requiring_a_signature_except_in(&[&format!("{MIRROR}/app")]).await;

    let (status, body) = pulled_through(&mirroring, MIRROR);

    assert_eq!(status, 200, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_image_is_refused_through_a_remote_whose_name_only_starts_as_the_one_named() {
    let mirroring = requiring_a_signature_except_in(&["team"]).await;

    let (status, body) = pulled_through(&mirroring, MIRROR);

    assert_eq!(status, 403, "{body}");
}
