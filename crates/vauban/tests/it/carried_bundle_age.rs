//! A bundle of advisories an operator carried in, read twice unchanged: the Overview, the figure
//! the chart alerts on and a policy's rule on old advisory data go by the newest advisory in it.

use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vauban_intel::application::feed_age;
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::served_registry::ServedRegistry;

const CHARTS: &str = "team/charts";
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const THREE_DAYS: i64 = 3 * 24 * 60 * 60;

/// Writes `feed` into the bundle at `root`, holding one advisory last modified `age` ago.
fn carry(root: &Path, feed: &str, age: time::Duration) {
    let modified = (OffsetDateTime::now_utc() - age)
        .format(&Rfc3339)
        .expect("an instant is written");
    std::fs::create_dir(root.join(feed)).expect("a feed directory");
    let file = std::fs::File::create(root.join(feed).join("all.zip")).expect("an archive");
    let mut archive = zip::ZipWriter::new(file);
    archive
        .start_file("record.json", zip::write::SimpleFileOptions::default())
        .expect("an entry");
    let record = json!({ "id": format!("OSV-{feed}"), "modified": modified });
    archive
        .write_all(record.to_string().as_bytes())
        .expect("a record");
    archive.finish().expect("a finished archive");
}

/// The registry once `maintain` read twice a bundle whose newest advisory is three days old, beside
/// a feed whose own is a year old.
async fn having_read_twice_a_bundle_three_days_old() -> ServedRegistry {
    let registry = ServedRegistry::holding(&[CHARTS]).await;
    let bundle = tempfile::tempdir().expect("a temporary directory");
    carry(bundle.path(), "busy", time::Duration::days(3));
    carry(bundle.path(), "quiet", time::Duration::days(365));
    for _ in 0..2 {
        let maintained = registry
            .database
            .vauban("maintain")
            .env("VAUBAN_ADVISORY_FEEDS", "busy,quiet")
            .env("VAUBAN_ADVISORY_MIRROR", bundle.path())
            .output()
            .expect("vauban maintain runs");
        assert!(maintained.status.success(), "{maintained:?}");
    }
    registry
}

/// Whether `seconds` is three days, give or take the minutes a spec may take.
fn is_three_days(seconds: i64) -> bool {
    (THREE_DAYS..THREE_DAYS + 600).contains(&seconds)
}

#[tokio::test]
async fn the_overview_says_how_old_the_newest_advisory_of_a_carried_bundle_is() {
    let registry = having_read_twice_a_bundle_three_days_old().await;

    let overview = registry.reads_signed_in("/api/overview").json();

    let feed = &overview["health"]["feed"];
    assert_eq!(
        (
            feed["ageSeconds"].as_i64().map(is_three_days),
            &feed["isBreaching"]
        ),
        (Some(true), &json!(true)),
        "{overview}"
    );
}

#[tokio::test]
async fn the_age_alerted_on_is_that_of_the_newest_advisory_of_a_carried_bundle() {
    let registry = having_read_twice_a_bundle_three_days_old().await;
    let sets = PostgresAdvisorySets::new(registry.database.pool().await);

    let sample = feed_age(&sets, OffsetDateTime::now_utc())
        .await
        .expect("the feeds are readable")
        .expect("the feeds have synced");

    #[expect(clippy::cast_possible_truncation, reason = "a few days, in seconds")]
    let seconds = sample.value as i64;
    assert!(is_three_days(seconds), "{sample:?}");
}

/// What a pull of a chart is answered where advisories may be `maximum_age_hours` old at most.
async fn pulled_where_advisories_may_be(maximum_age_hours: u32) -> u16 {
    let registry = having_read_twice_a_bundle_three_days_old().await;
    let pool = registry.database.pool().await;
    let policies = PostgresPolicies::new(pool.clone());
    let (version, _) = policies.current().await.expect("a policy is in force");
    let policy = Policy::new(vec![AuthoredRule {
        id: "fresh-advisories".to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::AdvisoryDataStaleness { maximum_age_hours },
    }])
    .expect("one rule");
    policies
        .supersede(version, &policy)
        .await
        .expect("the policy is in force");
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true")
        .execute(&pool)
        .await
        .expect("the repository enforces policy");
    let config = br#"{"name":"app","version":"1.0.0","apiVersion":"v2"}"#;
    let content = b"a chart";
    let manifest = json!({
        "schemaVersion": 2, "mediaType": MANIFEST,
        "config": {
            "mediaType": "application/vnd.cncf.helm.config.v1+json",
            "digest": registry.uploads(CHARTS, config), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
            "digest": registry.uploads(CHARTS, content), "size": content.len(),
        }],
    });
    let chart = registry.pushes(CHARTS, MANIFEST, &manifest.to_string());
    let asked = Instant::now();
    loop {
        let path = format!("/v2/{CHARTS}/manifests/{chart}");
        let answer = registry.asks("GET", &path, MANIFEST, b"");
        if answer.status != 503 || asked.elapsed() > Duration::from_secs(20) {
            return answer.status;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn a_pull_is_refused_once_a_carried_bundle_is_older_than_the_policy_allows() {
    assert_eq!(pulled_where_advisories_may_be(48).await, 403);
}

#[tokio::test]
async fn a_pull_is_served_while_a_carried_bundle_is_as_recent_as_the_policy_asks() {
    assert_eq!(pulled_where_advisories_may_be(96).await, 200);
}
