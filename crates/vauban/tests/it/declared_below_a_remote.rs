//! A path a remote of a whole registry already holds an image under, then given a line of its own:
//! the line decides everything about it, as for a path declared before any image was held.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_provenance::application::port::TrustPolicies;
use vauban_provenance::domain::TrustPolicy;
use vauban_provenance::infrastructure::PostgresTrustPolicies;

use crate::exempted_repositories::{of_the_whole_upstream, requiring_a_signature_except_in};
use crate::own_sigstore::OwnSigstore;
use crate::signed_upstream::{IMAGE, MIRROR, Mirroring, Upstream};

const GROUP: &str = "all";

/// [`MIRROR`], holding one unsigned image below it, `app`, where policy requires a signature.
struct Held {
    mirroring: Mirroring,
    upstream: String,
}

impl Held {
    async fn below_a_remote() -> Self {
        Self::below_a_remote_exempted_with(&[]).await
    }

    async fn below_a_remote_exempted_with(exempted: &[&str]) -> Self {
        let held = Self::not_yet(requiring_a_signature_except_in(exempted).await).await;
        held.pulled_through(MIRROR);
        held
    }

    /// The same, the image signed by whom the remote trusts, and not held yet.
    async fn not_yet_but_signed() -> Self {
        let sigstore = OwnSigstore::new();
        let (mut upstream, image) = Upstream::holding_an_image();
        upstream.sign_by_a_referrer(&sigstore, &image);
        let mirroring = Mirroring::of(upstream, &sigstore).await;
        of_the_whole_upstream(&mirroring).await;
        Self::not_yet(mirroring).await
    }

    async fn not_yet(mirroring: Mirroring) -> Self {
        let upstream = sqlx::query_scalar("SELECT upstream FROM repository WHERE name = $1")
            .bind(MIRROR)
            .fetch_one(&mirroring.registry.database.pool().await)
            .await
            .expect("the remote has an upstream");
        Self {
            mirroring,
            upstream,
        }
    }

    /// What a pull of the image through `declared` is answered.
    fn pulled_through(&self, declared: &str) -> u16 {
        let path = format!("/v2/{declared}/app/manifests/1.0");
        self.mirroring
            .registry
            .asks("GET", &path, IMAGE, b"")
            .status
    }

    fn remote(&self, rules: &str) -> String {
        format!("{MIRROR}={};{rules}", self.upstream)
    }

    fn path(&self, rules: &str) -> String {
        format!("{MIRROR}/app={}/app;{rules}", self.upstream)
    }

    /// Applies `lines` as the whole declaration, and answers what `maintain` says of it.
    fn declares(&self, lines: &[String]) -> String {
        let output = self
            .mirroring
            .registry
            .database
            .vauban("maintain")
            .arg("--apply-declaration")
            .env("VAUBAN_REPOSITORIES", lines.join(","))
            .output()
            .expect("vauban maintain runs");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).expect("what it says is text")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn enforces_policy_by_its_own_line_where_the_remote_does_not() {
    let held = Held::below_a_remote().await;

    held.declares(&[
        held.remote("enforce=off;read=holder"),
        held.path("enforce;read=holder"),
    ]);

    assert_eq!(held.pulled_through(MIRROR), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn leaves_policy_unenforced_by_its_own_line_where_the_remote_enforces_it() {
    let held = Held::below_a_remote().await;

    held.declares(&[
        held.remote("enforce;read=holder"),
        held.path("enforce=off;read=holder"),
    ]);

    assert_eq!(held.pulled_through(MIRROR), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn is_read_by_nobody_its_own_line_leaves_out() {
    let held = Held::below_a_remote().await;

    held.declares(&[
        held.remote("enforce=off;read=holder"),
        held.path("enforce=off"),
    ]);

    assert_eq!(held.pulled_through(MIRROR), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn is_read_by_whom_its_own_line_alone_names() {
    let held = Held::below_a_remote().await;

    held.declares(&[
        held.remote("enforce=off"),
        held.path("enforce=off;read=holder"),
    ]);

    assert_eq!(held.pulled_through(MIRROR), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn is_read_through_a_group_of_its_remote_by_nobody_its_own_line_leaves_out() {
    let held = Held::below_a_remote().await;

    held.declares(&[
        held.remote("enforce=off;read=holder"),
        held.path("enforce=off"),
        format!("{GROUP}=[{MIRROR}];enforce=off;read=holder"),
    ]);

    assert_eq!(held.pulled_through(GROUP), 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn is_judged_again_once_its_own_line_takes_it_from_what_its_remote_is_exempted_from() {
    let held = Held::below_a_remote_exempted_with(&[MIRROR]).await;
    kept_as_compliant(&held).await;
    assert_eq!(held.pulled_through(MIRROR), 200);

    held.declares(&[
        held.remote("enforce;read=holder"),
        held.path("enforce;read=holder"),
    ]);

    assert_eq!(held.pulled_through(MIRROR), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn is_retired_once_its_own_line_is_taken_away() {
    let held = Held::below_a_remote().await;
    held.declares(&[held.remote("read=holder"), held.path("read=holder")]);

    let said = held.declares(&[held.remote("read=holder")]);

    assert!(said.contains(&format!("retired `{MIRROR}/app`")), "{said}");
}

/// Keeps the image's verdict as one of an image whose composition is known, compliant, below a
/// remote that names nobody it trusts.
async fn kept_as_compliant(held: &Held) {
    held.mirroring
        .registry
        .database
        .as_superuser(
            "DELETE FROM vauban.trust_policy;
             UPDATE vauban.verdict
             SET state = 'compliant', reason = NULL, provenance_revision = 0",
        )
        .await;
}

/// How many times the audit record holds `code`.
async fn audited(held: &Held, code: &str) -> i64 {
    let audit = PgPool::connect(&held.mirroring.registry.database.audit_url())
        .await
        .expect("the audit writer connects");
    sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE code = $1")
        .bind(code)
        .fetch_one(&audit)
        .await
        .expect("the audit writer reads the record")
}

#[tokio::test(flavor = "multi_thread")]
async fn is_audited_once_however_often_the_same_list_is_applied() {
    let held = Held::below_a_remote().await;
    let lines = [held.remote("read=holder"), held.path("read=holder")];

    held.declares(&lines);
    held.declares(&lines);

    assert_eq!(
        (
            audited(&held, "repository_declared_itself").await,
            audited(&held, "trust_policy_declared").await
        ),
        (1, 1)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn trusts_whom_its_remote_trusted_when_given_its_own_line() {
    let held = Held::not_yet_but_signed().await;
    held.pulled_through(MIRROR);

    held.declares(&[
        held.remote("enforce;read=holder"),
        held.path("enforce;read=holder"),
    ]);

    assert_eq!(held.pulled_through(MIRROR), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn goes_on_trusting_them_once_its_remote_trusts_nobody() {
    let held = Held::not_yet_but_signed().await;
    held.pulled_through(MIRROR);
    held.declares(&[
        held.remote("enforce;read=holder"),
        held.path("enforce;read=holder"),
    ]);

    trusts_nobody(&held, MIRROR).await;

    assert_eq!(held.pulled_through(MIRROR), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn trusts_whom_its_remote_does_when_declared_before_an_image_was_held() {
    let held = Held::not_yet_but_signed().await;

    held.declares(&[
        held.remote("enforce;read=holder"),
        held.path("enforce;read=holder"),
    ]);

    assert_eq!(held.pulled_through(MIRROR), 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn enforces_policy_as_its_remote_does_when_declared_before_an_image_was_held() {
    let held = Held::not_yet(requiring_a_signature_except_in(&[]).await).await;

    held.declares(&[held.remote("read=holder"), held.path("read=holder")]);

    assert_eq!(held.pulled_through(MIRROR), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn trusts_nobody_when_declared_over_another_upstream_than_its_remote_s() {
    let held = Held::not_yet_but_signed().await;
    let another = held.path("read=holder").replace("127.0.0.1", "localhost");

    held.declares(&[held.remote("read=holder"), another]);

    assert_eq!(held.pulled_through(MIRROR), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn trusts_whom_the_nearest_remote_does_when_both_are_declared_in_the_same_list() {
    let held = Held::not_yet_but_signed().await;
    let nearer = format!("{MIRROR}/nearer");
    let below = format!("{nearer}/app");

    held.declares(&[
        held.remote("read=holder"),
        format!("{nearer}=registry.example"),
        format!("{below}={}/nearer/app", held.upstream),
    ]);

    assert!(trust_of(&held, &below).await.signers.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn trusts_nobody_past_a_local_repository_between_it_and_its_remote() {
    let held = Held::not_yet_but_signed().await;
    let below = format!("{MIRROR}/team/app");

    held.declares(&[
        held.remote("read=holder"),
        format!("{MIRROR}/team"),
        format!("{below}={}/team/app", held.upstream),
    ]);

    assert!(trust_of(&held, &below).await.signers.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn trusts_nobody_when_declared_below_a_remote_the_list_leaves_out() {
    let held = Held::not_yet_but_signed().await;

    held.declares(&[held.path("enforce;read=holder")]);

    assert_eq!(held.pulled_through(MIRROR), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn trusts_nobody_when_its_remote_moves_to_another_upstream_in_the_same_list() {
    let held = Held::not_yet_but_signed().await;

    held.declares(&[
        format!("{MIRROR}=registry.example;read=holder"),
        held.path("read=holder"),
    ]);

    assert_eq!(held.pulled_through(MIRROR), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn trusts_whom_its_remote_does_when_both_name_the_upstream_the_remote_moves_to() {
    let held = Held::not_yet_but_signed().await;
    let path = format!("{MIRROR}/app");

    held.declares(&[
        format!("{MIRROR}=registry.example"),
        format!("{path}=registry.example/app"),
    ]);

    assert_eq!(
        trust_of(&held, &path).await.signers,
        trust_of(&held, MIRROR).await.signers
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn goes_on_trusting_whom_its_remote_did_when_that_one_moves_to_another_upstream() {
    let held = Held::not_yet_but_signed().await;
    held.pulled_through(MIRROR);

    held.declares(&[
        format!("{MIRROR}=registry.example;read=holder"),
        held.path("read=holder"),
    ]);

    assert_eq!(held.pulled_through(MIRROR), 200);
}

async fn trust_of(held: &Held, repository: &str) -> TrustPolicy {
    let pool = held.mirroring.registry.database.pool().await;
    let id: Uuid = sqlx::query_scalar("SELECT id FROM repository WHERE name = $1")
        .bind(repository)
        .fetch_one(&pool)
        .await
        .expect("the repository is kept");
    PostgresTrustPolicies::new(pool)
        .current(id)
        .await
        .expect("its trust is readable")
}

/// Declares that `repository` trusts nobody from now on.
async fn trusts_nobody(held: &Held, repository: &str) {
    let in_force = trust_of(held, repository).await;
    let nobody = TrustPolicy {
        version: in_force.version + 1,
        ..TrustPolicy::none(in_force.repository)
    };
    PostgresTrustPolicies::new(held.mirroring.registry.database.pool().await)
        .keep(&nobody, repository)
        .await
        .expect("the trust is kept");
}
