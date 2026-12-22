use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy::application::port::{CachedVerdictStates, Denials, KeptVerdict, VerdictCache};
use vauban_policy::domain::{Denial, Judged, Severity, UnevaluableReason, Verdict, VerdictKey};
use vauban_policy::infrastructure::postgres::{PostgresDenials, PostgresVerdictCache};
use vauban_policy_contract::VerdictState;
use vauban_provenance::contract::SignatureShortfall;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn key_of_a_new_artefact(pool: &PgPool) -> VerdictKey {
    let artefact_id = Uuid::now_v7();
    let digest = format!("sha256:{:0>64}", artefact_id.simple());
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(artefact_id)
        .bind(&digest)
        .execute(pool)
        .await
        .expect("an artefact is kept");
    VerdictKey {
        repository: "team/app".to_owned(),
        artefact_digest: digest,
        artefact_facts_version: 3,
        matched_facts_version: 3,
        provenance_revision: 0,
        policy_version: 5,
        advisory_set_version: 7,
        waiver_set_version: 11,
    }
}

const CHECK_VIOLATION: &str = "23514";
const FOREIGN_KEY_VIOLATION: &str = "23503";

fn is_violation<T>(result: Result<T, sqlx::Error>, code: &str) -> bool {
    matches!(result, Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some(code))
}

fn is_check_violation<T>(result: Result<T, sqlx::Error>) -> bool {
    is_violation(result, CHECK_VIOLATION)
}

fn denial() -> Denial {
    Denial::mint(
        "severity_threshold".to_owned(),
        "alice".to_owned(),
        OffsetDateTime::from_unix_timestamp(1_796_400_000).expect("a valid instant"),
    )
}

#[tokio::test]
async fn finds_a_compliant_verdict_under_its_key() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, None)
        .await
        .unwrap();
    assert_eq!(
        cache.find(&key).await.unwrap(),
        Some(Verdict::Compliant { key: key.clone() })
    );
}

#[tokio::test]
async fn finds_each_verdict_of_a_page_in_the_order_asked() {
    let pool = pool().await;
    let (compliant, refused, never_judged, unevaluable, lapsed) = (
        key_of_a_new_artefact(&pool).await,
        key_of_a_new_artefact(&pool).await,
        key_of_a_new_artefact(&pool).await,
        key_of_a_new_artefact(&pool).await,
        key_of_a_new_artefact(&pool).await,
    );
    let judged = [
        Verdict::Unevaluable {
            key: unevaluable.clone(),
            reason: UnevaluableReason::CompositionUnknown,
        },
        Verdict::NonCompliant {
            key: refused.clone(),
            denial: Box::new(Denial {
                authority: Some(Uuid::now_v7()),
                judged: Some(Judged {
                    repository: refused.repository.clone(),
                    artefact: refused.artefact_digest.clone(),
                    advisory_set: refused.advisory_set_version,
                }),
                severity: Some(Severity::Critical),
                advisory: Some("CVE-2026-1234".to_owned()),
                ..denial()
            }),
        },
        Verdict::Compliant {
            key: compliant.clone(),
        },
    ];
    let mut page: Vec<KeptVerdict> = judged
        .iter()
        .map(|verdict| KeptVerdict {
            verdict: verdict.clone(),
            valid_until: None,
        })
        .collect();
    page.push(KeptVerdict {
        verdict: Verdict::Compliant {
            key: lapsed.clone(),
        },
        valid_until: Some(OffsetDateTime::now_utc() - time::Duration::hours(1)),
    });
    let cache = PostgresVerdictCache::new(pool);
    cache.keep_among(&page).await.expect("the page is kept");

    let found = cache
        .find_among(&[compliant, refused, never_judged, unevaluable, lapsed])
        .await
        .expect("the cache is readable");

    let [unevaluable, refused, compliant] = judged.map(Some);
    assert_eq!(found, vec![compliant, refused, None, unevaluable, None]);
}

#[tokio::test]
async fn finds_a_non_compliant_verdict_with_its_denial() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(denial()),
    };
    cache.keep(&verdict, None).await.unwrap();
    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

fn a_denial_with_every_field_set(key: &VerdictKey) -> Denial {
    Denial {
        advisory: Some("CVE-2026-1234".to_owned()),
        component: Some("pkg:deb/debian/openssl@3.0.1".to_owned()),
        path: Some("/var/lib/dpkg/status".to_owned()),
        authority: Some(Uuid::now_v7()),
        judged: Some(Judged {
            repository: key.repository.clone(),
            artefact: key.artefact_digest.clone(),
            advisory_set: key.advisory_set_version,
        }),
        severity: Some(Severity::Critical),
        fixed_version: Some("3.0.2".to_owned()),
        signature: Some(SignatureShortfall::SignedByUntrusted {
            signer: "a stranger".to_owned(),
        }),
        ..Denial::mint(
            "severity_threshold".to_owned(),
            "alice".to_owned(),
            OffsetDateTime::from_unix_timestamp_nanos(1_796_400_000_123_456_000)
                .expect("a valid instant"),
        )
    }
}

#[tokio::test]
async fn finds_a_non_compliant_verdict_with_every_field_of_its_denial() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(a_denial_with_every_field_set(&key)),
    };
    cache.keep(&verdict, None).await.unwrap();
    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn finds_the_same_denial_whatever_time_zone_the_session_reads_in() {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let options = url
        .parse::<PgConnectOptions>()
        .expect("a database URL")
        .options([("TimeZone", "Europe/Paris")]);
    let pool = PgPool::connect_with(options)
        .await
        .expect("the migrated database `just up` starts");
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(a_denial_with_every_field_set(&key)),
    };
    cache.keep(&verdict, None).await.unwrap();
    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn finds_an_unevaluable_verdict_with_its_reason() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::Unevaluable {
        key: key.clone(),
        reason: UnevaluableReason::CompositionUnknown,
    };
    cache.keep(&verdict, None).await.unwrap();
    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

async fn found_after_keeping(reason: UnevaluableReason) -> Option<Verdict> {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(
            &Verdict::Unevaluable {
                key: key.clone(),
                reason,
            },
            None,
        )
        .await
        .unwrap();
    cache.find(&key).await.unwrap()
}

#[tokio::test]
async fn finds_no_verdict_an_earlier_version_kept_while_a_composition_was_not_recorded() {
    let found = found_after_keeping(UnevaluableReason::CompositionNotRecorded).await;
    assert_eq!(found, None);
}

#[tokio::test]
async fn keeps_a_partial_composition_as_the_reason() {
    let found = found_after_keeping(UnevaluableReason::CompositionPartial).await;
    assert!(matches!(
        found,
        Some(Verdict::Unevaluable {
            reason: UnevaluableReason::CompositionPartial,
            ..
        })
    ));
}

#[tokio::test]
async fn keeps_unverifiable_provenance_as_the_reason() {
    let found = found_after_keeping(UnevaluableReason::ProvenanceUnverifiable).await;
    assert!(matches!(
        found,
        Some(Verdict::Unevaluable {
            reason: UnevaluableReason::ProvenanceUnverifiable,
            ..
        })
    ));
}

#[tokio::test]
async fn keeps_unavailable_policy_inputs_as_the_reason() {
    let found = found_after_keeping(UnevaluableReason::PolicyInputsUnavailable).await;
    assert!(matches!(
        found,
        Some(Verdict::Unevaluable {
            reason: UnevaluableReason::PolicyInputsUnavailable,
            ..
        })
    ));
}

#[tokio::test]
async fn finds_nothing_under_a_key_never_judged() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    assert_eq!(cache.find(&key).await.unwrap(), None);
}

#[tokio::test]
async fn keeping_a_verdict_again_changes_nothing() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(denial()),
    };
    cache.keep(&verdict, None).await.unwrap();
    cache.keep(&verdict, None).await.unwrap();
    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn new_artefact_facts_make_the_old_verdict_unreachable() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, None)
        .await
        .unwrap();
    let newer = VerdictKey {
        artefact_facts_version: key.artefact_facts_version + 1,
        ..key.clone()
    };
    assert_eq!(cache.find(&newer).await.unwrap(), None);
}

#[tokio::test]
async fn findings_matched_since_make_the_old_verdict_unreachable() {
    let pool = pool().await;
    let key = VerdictKey {
        matched_facts_version: 0,
        ..key_of_a_new_artefact(&pool).await
    };
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, None)
        .await
        .unwrap();
    let matched = VerdictKey {
        matched_facts_version: key.artefact_facts_version,
        ..key.clone()
    };
    assert_eq!(cache.find(&matched).await.unwrap(), None);
}

#[tokio::test]
async fn a_verdict_judged_before_the_artefact_s_provenance_changed_is_unreachable() {
    let pool = pool().await;
    let cache = PostgresVerdictCache::new(pool.clone());
    let key = key_of_a_new_artefact(&pool).await;
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, None)
        .await
        .unwrap();

    let since = VerdictKey {
        provenance_revision: key.provenance_revision + 1,
        ..key
    };

    assert_eq!(cache.find(&since).await.unwrap(), None);
}

#[tokio::test]
async fn a_verdict_state_judged_before_the_artefact_s_provenance_changed_is_not_read() {
    let pool = pool().await;
    let cache = PostgresVerdictCache::new(pool.clone());
    let before = key_of_a_new_artefact(&pool).await;
    let since = VerdictKey {
        provenance_revision: before.provenance_revision + 1,
        ..before.clone()
    };
    cache
        .keep(
            &Verdict::Compliant {
                key: before.clone(),
            },
            None,
        )
        .await
        .unwrap();

    let states = cache.states(&[before, since]).await.unwrap();

    assert_eq!(states, [Some(VerdictState::Compliant), None]);
}

#[tokio::test]
async fn a_new_policy_version_makes_the_old_verdict_unreachable() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, None)
        .await
        .unwrap();
    let newer = VerdictKey {
        policy_version: key.policy_version + 1,
        ..key.clone()
    };
    assert_eq!(cache.find(&newer).await.unwrap(), None);
}

#[tokio::test]
async fn a_verdict_is_still_found_once_a_new_advisory_set_left_its_findings_as_they_were() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, None)
        .await
        .unwrap();
    let newer = VerdictKey {
        advisory_set_version: key.advisory_set_version + 1,
        ..key.clone()
    };

    let found = cache.find(&newer).await.unwrap();

    assert_eq!(found, Some(Verdict::Compliant { key: newer }));
}

#[tokio::test]
async fn a_verdict_state_is_still_read_once_a_new_advisory_set_left_its_findings_as_they_were() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, None)
        .await
        .unwrap();
    let newer = VerdictKey {
        advisory_set_version: key.advisory_set_version + 1,
        ..key
    };

    let states = cache.states(&[newer]).await.unwrap();

    assert_eq!(states, [Some(VerdictState::Compliant)]);
}

#[tokio::test]
async fn a_new_waiver_set_makes_the_old_verdict_unreachable() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, None)
        .await
        .unwrap();
    let newer = VerdictKey {
        waiver_set_version: key.waiver_set_version + 1,
        ..key.clone()
    };
    assert_eq!(cache.find(&newer).await.unwrap(), None);
}

#[tokio::test]
async fn the_store_refuses_a_non_compliant_row_without_a_denial() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let refused = sqlx::query(
        "INSERT INTO verdict (repository, artefact_digest, artefact_facts_version, policy_version,
                              advisory_set_version, waiver_set_version, state)
         VALUES ($1, $2, 3, 5, 7, 11, 'non_compliant')",
    )
    .bind(&key.repository)
    .bind(&key.artefact_digest)
    .execute(&pool)
    .await;
    assert!(is_check_violation(refused));
}

#[tokio::test]
async fn the_store_refuses_an_unevaluable_row_without_a_reason() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let refused = sqlx::query(
        "INSERT INTO verdict (repository, artefact_digest, artefact_facts_version, policy_version,
                              advisory_set_version, waiver_set_version, state)
         VALUES ($1, $2, 3, 5, 7, 11, 'unevaluable')",
    )
    .bind(&key.repository)
    .bind(&key.artefact_digest)
    .execute(&pool)
    .await;
    assert!(is_check_violation(refused));
}

#[tokio::test]
async fn the_store_refuses_a_verdict_naming_a_denial_never_kept() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let refused = sqlx::query(
        "INSERT INTO verdict (repository, artefact_digest, artefact_facts_version, policy_version,
                              advisory_set_version, waiver_set_version, state, denial_ref)
         VALUES ($1, $2, 3, 5, 7, 11, 'non_compliant', 'dn_never_minted')",
    )
    .bind(&key.repository)
    .bind(&key.artefact_digest)
    .execute(&pool)
    .await;
    assert!(is_violation(refused, FOREIGN_KEY_VIOLATION));
}

#[tokio::test]
async fn a_verdict_judged_for_one_repository_is_unreachable_from_another() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, None)
        .await
        .unwrap();
    let elsewhere = VerdictKey {
        repository: "team/other".to_owned(),
        ..key
    };
    assert_eq!(cache.find(&elsewhere).await.unwrap(), None);
}

#[tokio::test]
async fn a_denial_keeps_the_finding_behind_it() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(Denial {
            advisory: Some("CVE-2026-1234".to_owned()),
            component: Some("pkg:deb/debian/openssl@3.0.1".to_owned()),
            path: Some("/var/lib/dpkg/status".to_owned()),
            ..denial()
        }),
    };
    cache.keep(&verdict, None).await.unwrap();
    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn a_denial_keeps_the_authority_it_was_made_under() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(Denial {
            authority: Some(Uuid::now_v7()),
            ..denial()
        }),
    };
    cache.keep(&verdict, None).await.unwrap();
    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn a_denial_keeps_what_it_was_judged_on_and_the_fix_of_its_finding() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(Denial {
            judged: Some(Judged {
                repository: key.repository.clone(),
                artefact: key.artefact_digest.clone(),
                advisory_set: key.advisory_set_version,
            }),
            severity: Some(Severity::High),
            fixed_version: Some("3.0.2".to_owned()),
            ..denial()
        }),
    };
    cache.keep(&verdict, None).await.unwrap();
    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn a_kept_denial_is_found_under_its_reference() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let denial = denial();
    PostgresVerdictCache::new(pool.clone())
        .keep(
            &Verdict::NonCompliant {
                key,
                denial: Box::new(denial.clone()),
            },
            None,
        )
        .await
        .unwrap();
    let found = PostgresDenials::new(pool)
        .find(denial.reference.as_str())
        .await
        .unwrap();
    assert_eq!(found, Some(denial));
}

#[tokio::test]
async fn a_reference_never_minted_finds_no_denial() {
    let found = PostgresDenials::new(pool().await)
        .find("dn_never_minted")
        .await
        .unwrap();
    assert_eq!(found, None);
}

#[tokio::test]
async fn reads_the_states_kept_under_many_keys_at_once_in_the_order_asked() {
    let pool = pool().await;
    let (judged, never_judged) = (
        key_of_a_new_artefact(&pool).await,
        key_of_a_new_artefact(&pool).await,
    );
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(
            &Verdict::Compliant {
                key: judged.clone(),
            },
            None,
        )
        .await
        .expect("the verdict is kept");

    let states = cache
        .states(&[never_judged, judged])
        .await
        .expect("the states read");

    assert_eq!(states, [None, Some(VerdictState::Compliant)]);
}

fn an_hour_ago() -> Option<OffsetDateTime> {
    Some(OffsetDateTime::now_utc() - time::Duration::hours(1))
}

fn in_an_hour() -> Option<OffsetDateTime> {
    Some(OffsetDateTime::now_utc() + time::Duration::hours(1))
}

#[tokio::test]
async fn finds_a_verdict_its_waivers_still_hold() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::Compliant { key: key.clone() };
    cache.keep(&verdict, in_an_hour()).await.unwrap();

    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn finds_no_verdict_once_the_earliest_of_its_waivers_has_expired() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::Compliant { key: key.clone() };
    cache.keep(&verdict, an_hour_ago()).await.unwrap();

    assert_eq!(cache.find(&key).await.unwrap(), None);
}

#[tokio::test]
async fn reads_no_state_for_a_verdict_whose_waivers_have_expired() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, an_hour_ago())
        .await
        .unwrap();

    assert_eq!(cache.states(&[key]).await.unwrap(), [None]);
}

/// One connection whose `verdict` table takes any reason, as a newer version's migration would.
async fn pool_of_a_newer_version() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    sqlx::query(
        "CREATE TEMPORARY TABLE verdict
           (LIKE verdict INCLUDING DEFAULTS INCLUDING INDEXES)",
    )
    .execute(&pool)
    .await
    .expect("the session has its own verdicts");
    pool
}

async fn key_judged_for_a_reason_a_newer_version_added(pool: &PgPool) -> VerdictKey {
    let key = key_of_a_new_artefact(pool).await;
    sqlx::query(
        "INSERT INTO verdict
           (repository, artefact_digest, artefact_facts_version, matched_facts_version,
            policy_version, advisory_set_version, waiver_set_version, state, reason)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'unevaluable', 'a_reason_added_since')",
    )
    .bind(&key.repository)
    .bind(&key.artefact_digest)
    .bind(key.artefact_facts_version)
    .bind(key.matched_facts_version)
    .bind(key.policy_version)
    .bind(key.advisory_set_version)
    .bind(key.waiver_set_version)
    .execute(pool)
    .await
    .expect("the newer version keeps its verdict");
    key
}

#[tokio::test]
async fn finds_no_verdict_when_its_reason_is_unknown_to_this_version() {
    let pool = pool_of_a_newer_version().await;
    let key = key_judged_for_a_reason_a_newer_version_added(&pool).await;
    let cache = PostgresVerdictCache::new(pool);

    assert_eq!(cache.find(&key).await.expect("the cache reads"), None);
}

#[tokio::test]
async fn reads_no_state_for_a_verdict_whose_reason_is_unknown_to_this_version() {
    let pool = pool_of_a_newer_version().await;
    let key = key_judged_for_a_reason_a_newer_version_added(&pool).await;
    let cache = PostgresVerdictCache::new(pool);

    assert_eq!(cache.states(&[key]).await.expect("the states read"), [None]);
}

#[tokio::test]
async fn reads_no_state_an_earlier_version_kept_while_a_composition_was_not_recorded() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let waiting = Verdict::Unevaluable {
        key: key.clone(),
        reason: UnevaluableReason::CompositionNotRecorded,
    };
    cache.keep(&waiting, None).await.unwrap();
    assert_eq!(cache.states(&[key]).await.unwrap(), [None]);
}
