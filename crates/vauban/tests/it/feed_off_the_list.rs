//! An operator takes an advisory feed off the list `maintain` syncs: its age no longer counts and its
//! packages count as not compared, but what is known from it goes on deciding.

use std::io::Write;

use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vauban_identity_contract::Action;
use vauban_intel::application::feed_age;
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::components_not_compared::{APP, debian_image, judged};
use crate::served_registry::ServedRegistry;

const A_WEEK_IN_SECONDS: f64 = 7.0 * 24.0 * 60.0 * 60.0;

/// Runs `maintain` with `feeds` on the list, over a bundle whose Debian feed advises against the
/// package [`debian_image`] holds, each feed's advisory modified now.
fn maintained(registry: &ServedRegistry, feeds: &[&str]) {
    let modified = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("an instant is written");
    let bundle = tempfile::tempdir().expect("a temporary directory");
    for (feed, ecosystem) in [("Debian", "Debian:12"), ("npm", "npm")] {
        std::fs::create_dir(bundle.path().join(feed)).expect("a feed directory");
        let file = std::fs::File::create(bundle.path().join(feed).join("all.zip"));
        let mut archive = zip::ZipWriter::new(file.expect("an archive"));
        archive
            .start_file("record.json", zip::write::SimpleFileOptions::default())
            .expect("an entry");
        let record = json!({
            "id": format!("OSV-{feed}"), "modified": modified,
            "affected": [{
                "package": { "ecosystem": ecosystem, "name": "left-pad" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "2.0" }] }],
            }],
        });
        archive
            .write_all(record.to_string().as_bytes())
            .expect("a record");
        archive.finish().expect("a finished archive");
    }
    let mut maintain = registry.database.vauban("maintain");
    if !feeds.is_empty() {
        maintain
            .env("VAUBAN_ADVISORY_FEEDS", feeds.join(","))
            .env("VAUBAN_ADVISORY_MIRROR", bundle.path());
    }
    let maintained = maintain.output().expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
}

/// The registry once it synced both feeds.
async fn having_synced_debian_and_npm() -> ServedRegistry {
    let registry = ServedRegistry::holding(&[APP]).await;
    registry.lets_its_holder(Action::Administer).await;
    let policies = PostgresPolicies::new(registry.database.pool().await);
    let (version, _) = policies.current().await.expect("a policy is in force");
    let policy = Policy::new(vec![AuthoredRule {
        id: "nothing-high".to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::SeverityThreshold {
            minimum: Severity::High,
        },
    }])
    .expect("one rule");
    policies
        .supersede(version, &policy)
        .await
        .expect("the policy is in force");
    maintained(&registry, &["Debian", "npm"]);
    registry
}

async fn a_week_passes_without_a_sync(registry: &ServedRegistry) {
    registry
        .database
        .as_superuser(
            "UPDATE vauban.feed SET last_refreshed_at = last_refreshed_at - interval '7 days'",
        )
        .await;
}

/// The age the chart alerts on, in seconds, where there is one.
async fn age_alerted_on(registry: &ServedRegistry) -> Option<f64> {
    let sets = PostgresAdvisorySets::new(registry.database.pool().await);
    feed_age(&sets, OffsetDateTime::now_utc())
        .await
        .expect("the feeds are readable")
        .map(|sample| sample.value)
}

fn feeds_named(registry: &ServedRegistry) -> Vec<Value> {
    let feeds = registry.reads_signed_in("/api/advisory-feeds").json();
    let feeds = feeds["feeds"].as_array().expect("the feeds are listed");
    feeds.iter().map(|feed| feed["name"].clone()).collect()
}

fn findings(registry: &ServedRegistry, image: &str) -> Value {
    registry
        .reads_signed_in(&format!("/api/artefacts/{image}/findings"))
        .json()
}

#[tokio::test]
async fn the_advisories_are_as_old_as_those_of_the_feeds_on_the_list() {
    let registry = having_synced_debian_and_npm().await;
    a_week_passes_without_a_sync(&registry).await;

    maintained(&registry, &["npm"]);

    let overview = registry.reads_signed_in("/api/overview").json();
    assert_eq!(
        (
            age_alerted_on(&registry)
                .await
                .map(|age| age < A_WEEK_IN_SECONDS),
            &overview["health"]["feed"]["isBreaching"],
            feeds_named(&registry)
        ),
        (Some(true), &json!(false), vec![json!("npm")])
    );
}

#[tokio::test]
async fn a_package_of_a_feed_off_the_list_counts_as_not_compared() {
    let registry = having_synced_debian_and_npm().await;
    let image = debian_image(&registry);
    judged(&registry, &image).await;
    let before = findings(&registry, &image)["comparison"].clone();

    maintained(&registry, &["npm"]);

    let listed = registry.reads_signed_in("/api/artefacts").json();
    assert_eq!(
        (
            before,
            &findings(&registry, &image)["comparison"],
            &listed["artefacts"][0]["uncompared"]
        ),
        (
            json!({ "components": 1, "uncompared": 0, "uncomparedSystems": [] }),
            &json!({ "components": 1, "uncompared": 1, "uncomparedSystems": ["Debian 12"] }),
            &json!(1)
        )
    );
}

#[tokio::test]
async fn an_advisory_known_from_a_feed_off_the_list_goes_on_refusing() {
    let registry = having_synced_debian_and_npm().await;
    let image = debian_image(&registry);
    judged(&registry, &image).await;

    maintained(&registry, &["npm"]);

    let finding = &findings(&registry, &image)["findings"][0];
    assert_eq!(
        (
            &judged(&registry, &image).await["verdict"],
            &finding["advisory"],
            &finding["isFeedSynced"]
        ),
        (&json!("non-compliant"), &json!("OSV-Debian"), &json!(false))
    );
}

#[tokio::test]
async fn with_no_feed_on_the_list_the_advisories_have_no_age() {
    let registry = having_synced_debian_and_npm().await;

    maintained(&registry, &[]);

    let overview = registry.reads_signed_in("/api/overview").json();
    assert_eq!(
        (
            age_alerted_on(&registry).await,
            &overview["health"]["feed"]["ageSeconds"],
            feeds_named(&registry)
        ),
        (None, &Value::Null, vec![])
    );
}

#[tokio::test]
async fn a_feed_listed_again_counts_again() {
    let registry = having_synced_debian_and_npm().await;
    let image = debian_image(&registry);
    judged(&registry, &image).await;
    maintained(&registry, &["npm"]);

    maintained(&registry, &["Debian", "npm"]);

    assert_eq!(
        (
            feeds_named(&registry),
            &findings(&registry, &image)["comparison"]["uncompared"]
        ),
        (vec![json!("Debian"), json!("npm")], &json!(0))
    );
}
