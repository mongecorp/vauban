//! An image refused for its age, then deleted and pushed again, starts its age anew in the
//! repository it was pushed to, and there alone.

use std::time::{Duration, Instant};

use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::served_registry::{Answer, ServedRegistry};

const PUSHED_AGAIN: &str = "team/pushed-again";
const LEFT_ALONE: &str = "team/left-alone";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const DELIVERED_WITHIN: Duration = Duration::from_secs(60);

/// Puts in force one rule, refusing what was pushed more than 30 days ago.
async fn older_than_30_days_is_refused(pool: &PgPool) {
    let policies = PostgresPolicies::new(pool.clone());
    let (version, _) = policies.current().await.expect("a policy is in force");
    let recent = Policy::new(vec![AuthoredRule {
        id: "recent".to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::ArtefactStaleness {
            maximum_age_days: 30,
        },
    }]);
    policies
        .supersede(version, &recent.expect("one rule"))
        .await
        .expect("the policy is in force");
}

/// Pushes one same image into `repository`, and answers its digest.
fn push(registry: &ServedRegistry, repository: &str) -> String {
    let config =
        r#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let mut layer = tar::Builder::new(Vec::new());
    for (path, content) in [
        ("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n"),
        (
            "var/lib/dpkg/status",
            "Package: left-pad\nStatus: install ok installed\nVersion: 1.0\n",
        ),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        layer
            .append_data(&mut header, path, content.as_bytes())
            .expect("a file is archived");
    }
    let layer = layer.into_inner().expect("a layer");
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(repository, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(repository, &layer), "size": layer.len(),
        }],
    });
    registry.pushes(repository, IMAGE, &manifest.to_string())
}

/// Completes once `work` has nothing left to deliver.
async fn all_delivered(pool: &PgPool) {
    let started = Instant::now();
    loop {
        let is_work_left: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM outbox WHERE available_at <= now())")
                .fetch_one(pool)
                .await
                .expect("the outbox is readable");
        if !is_work_left {
            return;
        }
        assert!(started.elapsed() < DELIVERED_WITHIN, "never all delivered");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn pulled(registry: &ServedRegistry, repository: &str, digest: &str) -> Answer {
    let path = format!("/v2/{repository}/manifests/{digest}");
    registry.asks("GET", &path, IMAGE, b"")
}

/// The reference of the refusal answered.
fn denial(answer: &Answer) -> String {
    answer.json()["errors"][0]["detail"]["denial"].to_string()
}

#[tokio::test]
async fn an_image_refused_for_its_age_is_served_again_where_it_is_deleted_and_pushed_again() {
    let registry = ServedRegistry::holding(&[PUSHED_AGAIN, LEFT_ALONE]).await;
    let pool = registry.database.pool().await;
    older_than_30_days_is_refused(&pool).await;
    let digest = push(&registry, PUSHED_AGAIN);
    push(&registry, LEFT_ALONE);
    all_delivered(&pool).await;
    let a_month_later = "UPDATE vauban.repository SET is_enforcement_enabled = true;
         UPDATE vauban.manifest SET pushed_at = pushed_at - interval '31 days';";
    registry.database.as_superuser(a_month_later).await;
    let refused = [PUSHED_AGAIN, LEFT_ALONE].map(|held| pulled(&registry, held, &digest));
    assert_eq!(refused.each_ref().map(|answer| answer.status), [403, 403]);

    let path = format!("/v2/{PUSHED_AGAIN}/manifests/{digest}");
    let deleted = registry.asks("DELETE", &path, IMAGE, b"");
    assert_eq!(deleted.status, 202, "{}", deleted.body);
    push(&registry, PUSHED_AGAIN);
    all_delivered(&pool).await;

    let [again, alone] = [PUSHED_AGAIN, LEFT_ALONE].map(|held| pulled(&registry, held, &digest));
    assert_eq!((again.status, alone.status), (200, 403));
    let same_refusal = denial(&refused[1]);
    assert_eq!(denial(&alone), same_refusal);
}
