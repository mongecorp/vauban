//! An advisory its feed stops listing stops refusing pulls, through `maintain`'s complete sync,
//! but never more of a feed at once than the install allows.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{
    AwaitedCompositions, COMPONENTS_EXTRACTED, CompositionQuality, Licence, ReadModelError,
    Uncomposed,
};
use vauban_composition::domain::{
    Component, Composition, IMAGE_MANIFESTS, Occurrence, PackageType,
};
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_intel::application::ArtefactMatching;
use vauban_intel::infrastructure::components_extracted::{ComponentsExtractedHandler, INTEL};
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisoryRanges, PostgresAdvisorySets, PostgresFindings, PostgresMatchingTurns,
};
use vauban_outbox::Worker;
use vauban_policy::application::port::{
    ArtefactEvaluation, ForeseeJudgement, JudgeArtefact, Policies,
};
use vauban_policy::application::{
    ArtefactJudging, CurrentVerdictKeys, PoliciesUnderNames, PullEnforcement, PullLimits,
};
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::postgres::{
    PostgresPolicies, PostgresVerdictCache, PostgresVersionsInForce, PostgresWaivers,
};
use vauban_policy::infrastructure::{AnnouncedProgress, NothingVerified};
use vauban_policy_contract::{Enforcement, PullDecision};
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_storage::contract::Digest;

use crate::draft_preview::Declared;
use crate::own_database::OwnDatabase;
use vauban_policy::infrastructure::NothingSupplied;
use vauban_registry::infrastructure::postgres::PostgresPlacements;

pub const REPOSITORY: &str = "team/app";
pub const AUTHORITY: Uuid = Uuid::from_u128(7);
pub const ADVISED_AGAINST_LEFT_PAD: &str = "GHSA-left-pad";

/// Every artefact here is composed, so none is awaited.
struct NoneAwaited;

impl AwaitedCompositions for NoneAwaited {
    async fn why_uncomposed(&self, _: &Digest) -> Result<Uncomposed, ReadModelError> {
        Ok(Uncomposed::Never)
    }
}

/// The key verdicts are kept under now, each version read where `serve` reads it.
pub fn keys(
    pool: &PgPool,
) -> CurrentVerdictKeys<
    PostgresCompositionRecords,
    PostgresFindings,
    PostgresProvenance,
    PostgresPlacements,
    PostgresAdvisorySets,
    PostgresVersionsInForce,
> {
    CurrentVerdictKeys::new(
        PostgresCompositionRecords::new(pool.clone()),
        PostgresFindings::new(pool.clone()),
        PostgresProvenance::new(pool.clone()),
        PostgresPlacements::new(pool.clone()),
        PostgresAdvisorySets::new(pool.clone()),
        PostgresVersionsInForce::new(pool.clone()),
    )
}

/// Judges as `serve` does.
pub fn judging(
    pool: &PgPool,
) -> impl JudgeArtefact + ArtefactEvaluation + ForeseeJudgement + use<> {
    ArtefactJudging {
        keys: keys(pool),
        cache: PostgresVerdictCache::new(pool.clone()),
        compositions: PostgresCompositionRecords::new(pool.clone()),
        awaited: NoneAwaited,
        findings: PostgresFindings::new(pool.clone()),
        advisory_set: PostgresAdvisorySets::new(pool.clone()),
        policies: PoliciesUnderNames {
            policies: PostgresPolicies::new(pool.clone()),
            names: Declared(Vec::new()),
        },
        waivers: PostgresWaivers::new(pool.clone()),
        provenance: NothingVerified,
        supply: NothingSupplied,
    }
}

/// What `serve` answers a pull of `digest` at once.
pub async fn pulled(pool: &PgPool, digest: &Digest) -> PullDecision {
    PullEnforcement::new(
        keys(pool),
        PostgresVerdictCache::new(pool.clone()),
        Arc::new(judging(pool)),
        AnnouncedProgress(Arc::default()),
        PullLimits {
            judging: Duration::from_secs(10),
            evaluation: Duration::from_secs(20),
        },
    )
    .waiting_at_most(0)
    .on_pull(REPOSITORY, AUTHORITY, digest, &OffsetDateTime::now_utc())
    .await
}

/// An npm record affecting every `package` below 1.0.1.
pub fn advisory(id: &str, package: &str) -> String {
    format!(
        r#"{{ "id": "{id}", "modified": "2026-11-30T10:00:00Z",
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
                              "ranges": [{{ "type": "SEMVER",
                                           "events": [{{ "introduced": "0" }}, {{ "fixed": "1.0.1" }}] }}] }}] }}"#
    )
}

/// The advisory against `left-pad` and eleven others, then only one of those eleven.
fn feed_before_and_after() -> (Vec<String>, Vec<String>) {
    let others: Vec<String> = (1..=11)
        .map(|n| advisory(&format!("GHSA-other-{n}"), &format!("other-{n}")))
        .collect();
    let mut before = vec![advisory(ADVISED_AGAINST_LEFT_PAD, "left-pad")];
    before.extend(others.iter().cloned());
    (before, vec![others[0].clone()])
}

/// Runs `maintain` over an npm mirror bundle holding `records`, with `settings` on top.
pub fn maintained(database: &OwnDatabase, records: &[String], settings: &[(&str, &str)]) {
    let mirror = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(mirror.path().join("npm")).expect("a feed directory");
    let file = std::fs::File::create(mirror.path().join("npm/all.zip")).expect("an archive");
    let mut archive = zip::ZipWriter::new(file);
    for (position, record) in records.iter().enumerate() {
        archive
            .start_file(
                format!("record-{position}.json"),
                zip::write::SimpleFileOptions::default(),
            )
            .expect("an entry");
        archive.write_all(record.as_bytes()).expect("a record");
    }
    archive.finish().expect("a finished archive");
    let maintained = database
        .vauban("maintain")
        .env("VAUBAN_ADVISORY_FEEDS", "npm")
        .env("VAUBAN_ADVISORY_MIRROR", mirror.path())
        .envs(settings.iter().copied())
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
}

/// Puts in force one rule, refusing what has a critical finding.
pub async fn critical_is_refused(pool: &PgPool) {
    let policies = PostgresPolicies::new(pool.clone());
    let (version, _) = policies.current().await.expect("a policy is in force");
    let refusing = Policy::new(vec![AuthoredRule {
        id: "no-critical".to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::SeverityThreshold {
            minimum: Severity::Critical,
        },
    }])
    .expect("one rule");
    policies
        .supersede(version, &refusing)
        .await
        .expect("the policy is in force");
}

/// An artefact whose composition is recorded holding `left-pad` 1.0.0, and matched as `work`
/// matches it.
pub async fn holding_left_pad(pool: &PgPool) -> Digest {
    let digest: Digest = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
        .parse()
        .expect("a well-formed digest");
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(Uuid::now_v7())
        .bind(digest.to_string())
        .execute(pool)
        .await
        .expect("the artefact is kept");
    let composition = Composition {
        quality: CompositionQuality::Complete,
        occurrences: vec![Occurrence {
            component: Component {
                package_type: PackageType::Npm,
                namespace: None,
                name: "left-pad".to_owned(),
                version: "1.0.0".to_owned(),
                architecture: None,
                distro: None,
                licence: Licence::Undetermined,
                source: None,
            },
            path: "/app/node_modules/left-pad/package.json".to_owned(),
            layer: digest.clone(),
        }],
    };
    PostgresCompositionRecords::new(pool.clone())
        .record(REPOSITORY, IMAGE_MANIFESTS[0], &digest, &composition, None)
        .await
        .expect("the composition is recorded");
    let matching = ArtefactMatching {
        compositions: PostgresCompositionRecords::new(pool.clone()),
        ranges: PostgresAdvisoryRanges::new(pool.clone()),
        findings: PostgresFindings::new(pool.clone()),
        turns: PostgresMatchingTurns::new(pool.clone()),
    };
    Worker::new(pool.clone(), Duration::from_secs(60))
        .subscribe(
            COMPONENTS_EXTRACTED,
            INTEL,
            ComponentsExtractedHandler::new(matching),
        )
        .deliver_next()
        .await
        .expect("the outbox is reachable");
    digest
}

#[tokio::test]
async fn a_pull_refused_for_an_advisory_its_feed_stops_listing_is_served_once_the_limit_allows_it()
{
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (before, after) = feed_before_and_after();
    maintained(&database, &before, &[]);
    critical_is_refused(&pool).await;
    let artefact = holding_left_pad(&pool).await;
    let refused = pulled(&pool, &artefact).await;

    maintained(&database, &after, &[]);
    let past_the_limit = pulled(&pool, &artefact).await;
    maintained(
        &database,
        &after,
        &[("VAUBAN_ADVISORY_UNLISTED_PERCENT", "100")],
    );
    let allowed = pulled(&pool, &artefact).await;

    assert!(matches!(refused, PullDecision::Refuse(_)), "{refused:?}");
    assert!(
        matches!(past_the_limit, PullDecision::Refuse(_)),
        "{past_the_limit:?}"
    );
    assert_eq!(allowed, PullDecision::Serve);
}
