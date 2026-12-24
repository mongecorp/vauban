use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_intel::contract::BaseScore;
use vauban_policy::application::port::{CachedVerdictStates, Denials, KeptVerdict, VerdictCache};
use vauban_policy::domain::{
    Denial, Judged, LicenceShortfall, ProvenanceShortfall, RefusalKind, Severity,
    SuppliedComposition, SupplySigner, SupplyStanding, UnevaluableReason, Verdict, VerdictKey,
};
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
        signing_indexes: String::new(),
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
            is_judged_on_claims: false,
        })
        .collect();
    page.push(KeptVerdict {
        verdict: Verdict::Compliant {
            key: lapsed.clone(),
        },
        valid_until: Some(OffsetDateTime::now_utc() - time::Duration::hours(1)),
        is_judged_on_claims: false,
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
        score: BaseScore::new(9.8),
        fixed_version: Some("3.0.2".to_owned()),
        trusted_by: Some("acme/releases".to_owned()),
        age_counted_from: Some(
            OffsetDateTime::from_unix_timestamp_nanos(1_793_800_000_123_456_000)
                .expect("a valid instant"),
        ),
        signature: Some(SignatureShortfall::SignedByUntrusted {
            identity: "a stranger".to_owned(),
            issuer: Some("https://accounts.google.com".to_owned()),
        }),
        supplied: Some(SupplyStanding::JudgedOn(SuppliedComposition {
            sbom: format!("sha256:{}", "7".repeat(64)),
            signer: SupplySigner::Identity {
                identity:
                    "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main"
                        .to_owned(),
                issuer: "https://token.actions.githubusercontent.com".to_owned(),
            },
            components: 3,
            uncompared: 1,
        })),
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

/// The words earlier versions kept a verdict under when its composition was unknown.
const EARLIER_WORDS: [&str; 2] = ["composition_unknown", "composition_unknown_judged"];

/// `key`'s verdict, unevaluable with its composition unknown, as the version writing `word` kept it.
async fn kept_by_an_earlier_version(pool: &PgPool, key: &VerdictKey, word: &str) {
    sqlx::query(
        "UPDATE verdict SET reason = $3
         WHERE repository = $1 AND artefact_digest = $2",
    )
    .bind(&key.repository)
    .bind(&key.artefact_digest)
    .bind(word)
    .execute(pool)
    .await
    .expect("the verdict is rewritten");
}

#[tokio::test]
async fn finds_no_verdict_an_earlier_version_kept_with_its_composition_unknown() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool.clone());
    let verdict = Verdict::Unevaluable {
        key: key.clone(),
        reason: UnevaluableReason::CompositionUnknown,
    };
    cache.keep(&verdict, None).await.unwrap();

    let mut found = Vec::new();
    for word in EARLIER_WORDS {
        kept_by_an_earlier_version(&pool, &key, word).await;
        found.push(cache.find(&key).await.unwrap());
    }

    assert_eq!(found, [None, None]);
}

#[tokio::test]
async fn a_verdict_an_earlier_version_kept_with_its_composition_unknown_is_replaced() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool.clone());
    let verdict = Verdict::Unevaluable {
        key: key.clone(),
        reason: UnevaluableReason::CompositionUnknown,
    };
    cache.keep(&verdict, None).await.unwrap();

    let mut found = Vec::new();
    for word in EARLIER_WORDS {
        kept_by_an_earlier_version(&pool, &key, word).await;
        cache.keep(&verdict, None).await.unwrap();
        found.push(cache.find(&key).await.unwrap());
    }

    assert_eq!(found, [Some(verdict.clone()), Some(verdict)]);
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
async fn a_verdict_judged_under_other_indexes_listing_the_artefact_is_unreachable() {
    let pool = pool().await;
    let cache = PostgresVerdictCache::new(pool.clone());
    let key = key_of_a_new_artefact(&pool).await;
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, None)
        .await
        .unwrap();

    let since = VerdictKey {
        signing_indexes: "a3".repeat(32),
        ..key
    };

    assert_eq!(cache.find(&since).await.unwrap(), None);
}

#[tokio::test]
async fn a_verdict_judged_under_other_indexes_is_replaced_by_one_judged_under_these() {
    let pool = pool().await;
    let cache = PostgresVerdictCache::new(pool.clone());
    let before = key_of_a_new_artefact(&pool).await;
    let since = VerdictKey {
        signing_indexes: "a3".repeat(32),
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
    let judged_since = Verdict::Unevaluable {
        key: since.clone(),
        reason: UnevaluableReason::PolicyInputsUnavailable,
    };
    cache.keep(&judged_since, None).await.unwrap();

    assert_eq!(
        (
            cache.find(&since).await.unwrap(),
            cache.find(&before).await.unwrap()
        ),
        (Some(judged_since), None)
    );
}

#[tokio::test]
async fn a_verdict_state_judged_under_other_indexes_listing_the_artefact_is_not_read() {
    let pool = pool().await;
    let cache = PostgresVerdictCache::new(pool.clone());
    let before = key_of_a_new_artefact(&pool).await;
    let since = VerdictKey {
        signing_indexes: "a3".repeat(32),
        ..before.clone()
    };
    cache
        .keep(&Verdict::Compliant { key: since.clone() }, None)
        .await
        .unwrap();

    let states = cache.states(&[since, before]).await.unwrap();

    assert_eq!(states, [Some(VerdictState::Compliant), None]);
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
async fn a_denial_keeps_the_provenance_shortfall_behind_it() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(Denial {
            provenance: Some(ProvenanceShortfall::SignedByUntrusted {
                attestation: format!("sha256:{}", "55".repeat(32)),
                identity: "ci@example.com".to_owned(),
                issuer: "https://accounts.google.com".to_owned(),
            }),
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

fn refused(key: &VerdictKey) -> Verdict {
    Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(Denial {
            judged: Some(Judged {
                repository: key.repository.clone(),
                artefact: key.artefact_digest.clone(),
                advisory_set: key.advisory_set_version,
            }),
            ..denial()
        }),
    }
}

/// A new key whose compliant verdict held until an hour ago.
async fn key_whose_verdict_expired(pool: &PgPool) -> VerdictKey {
    let key = key_of_a_new_artefact(pool).await;
    let compliant = Verdict::Compliant { key: key.clone() };
    let cache = PostgresVerdictCache::new(pool.clone());
    let keeping = cache.keep(&compliant, an_hour_ago()).await;
    keeping.expect("the verdict is kept");
    key
}

#[tokio::test]
async fn a_verdict_that_expired_gives_way_to_the_one_judged_after_it() {
    let pool = pool().await;
    let key = key_whose_verdict_expired(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let refusal = refused(&key);

    cache.keep(&refusal, None).await.unwrap();

    assert_eq!(cache.find(&key).await.unwrap(), Some(refusal));
}

#[tokio::test]
async fn a_verdict_judged_before_the_last_one_expired_does_not_come_back_over_its_replacement() {
    let pool = pool().await;
    let key = key_whose_verdict_expired(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let refusal = refused(&key);
    cache.keep(&refusal, None).await.unwrap();

    let judged_too_late = Verdict::Compliant { key: key.clone() };
    let answered = cache.keep(&judged_too_late, an_hour_ago()).await.unwrap();

    assert_eq!(
        (Some(answered), cache.find(&key).await.unwrap()),
        (Some(refusal.clone()), Some(refusal))
    );
}

async fn pool_named(name: &str) -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let options = url.parse::<PgConnectOptions>().expect("a database URL");
    PgPool::connect_with(options.application_name(name))
        .await
        .expect("the migrated database `just up` starts")
}

async fn denials_of(pool: &PgPool, key: &VerdictKey) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM denial WHERE artefact_digest = $1")
        .bind(&key.artefact_digest)
        .fetch_one(pool)
        .await
        .expect("the denials are readable")
}

/// Completes once `connections` named `name` wait for a lock.
async fn all_wait_for_a_lock(pool: &PgPool, name: &str, connections: i64) {
    for _ in 0..500 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
              WHERE application_name = $1 AND wait_event_type = 'Lock'",
        )
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("the connections are readable");
        if waiting == connections {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("never all waiting");
}

#[tokio::test]
async fn two_refusals_replacing_one_verdict_at_once_leave_one_denial_both_answer_with() {
    let pool = pool().await;
    let key = key_whose_verdict_expired(&pool).await;
    let name = Uuid::now_v7().to_string();
    let contending = pool_named(&name).await;
    let mut before_them = pool.begin().await.expect("a transaction");
    sqlx::query("SELECT 1 FROM verdict WHERE artefact_digest = $1 FOR UPDATE")
        .bind(&key.artefact_digest)
        .execute(&mut *before_them)
        .await
        .expect("the verdict is lockable");

    let [first, second] = [refused(&key), refused(&key)].map(|refusal| {
        let cache = PostgresVerdictCache::new(contending.clone());
        tokio::spawn(async move { cache.keep(&refusal, None).await })
    });
    all_wait_for_a_lock(&pool, &name, 2).await;
    before_them.commit().await.expect("the lock is released");
    let first = first.await.expect("keeping does not panic").unwrap();
    let second = second.await.expect("keeping does not panic").unwrap();

    let kept = PostgresVerdictCache::new(pool.clone()).find(&key).await;
    let denials = denials_of(&pool, &key).await;
    assert_eq!(kept.unwrap(), Some(first.clone()));
    assert_eq!((second, denials), (first, 1));
}

#[tokio::test]
async fn a_refusal_reached_while_another_first_judgement_is_kept_answers_that_one_and_no_denial_stays()
 {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let name = Uuid::now_v7().to_string();
    let contending = pool_named(&name).await;
    let mut first = pool.begin().await.expect("a transaction");
    sqlx::query(
        "INSERT INTO verdict (repository, artefact_digest, artefact_facts_version,
                              matched_facts_version, provenance_revision, policy_version,
                              waiver_set_version, advisory_set_version, state)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'compliant')",
    )
    .bind(&key.repository)
    .bind(&key.artefact_digest)
    .bind(key.artefact_facts_version)
    .bind(key.matched_facts_version)
    .bind(key.provenance_revision)
    .bind(key.policy_version)
    .bind(key.waiver_set_version)
    .bind(key.advisory_set_version)
    .execute(&mut *first)
    .await
    .expect("the first verdict is insertable");

    let (cache, refusal) = (PostgresVerdictCache::new(contending), refused(&key));
    let second = tokio::spawn(async move { cache.keep(&refusal, None).await });
    all_wait_for_a_lock(&pool, &name, 1).await;
    first.commit().await.expect("the first verdict is kept");

    let answered = second.await.expect("keeping does not panic").unwrap();
    let denials = denials_of(&pool, &key).await;
    assert_eq!((answered, denials), (Verdict::Compliant { key }, 0));
}

#[tokio::test]
async fn a_denial_reads_as_recorded_once_its_verdict_has_given_way() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool.clone());
    let refusal = refused(&key);
    cache.keep(&refusal, an_hour_ago()).await.unwrap();

    let compliant = Verdict::Compliant { key: key.clone() };
    cache.keep(&compliant, None).await.unwrap();

    assert_eq!(cache.find(&key).await.unwrap(), Some(compliant));
    let Verdict::NonCompliant { denial, .. } = refusal else {
        unreachable!("it is refused")
    };
    let denials = PostgresDenials::new(pool);
    let recorded = denials.find(denial.reference.as_str()).await.unwrap();
    assert_eq!(recorded, Some(*denial));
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

#[tokio::test]
async fn keeps_one_verdict_for_an_artefact_a_page_holds_twice() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let kept = KeptVerdict {
        verdict: Verdict::Compliant { key: key.clone() },
        valid_until: None,
        is_judged_on_claims: false,
    };
    let cache = PostgresVerdictCache::new(pool);

    let keeping = cache.keep_among(&[kept.clone(), kept]).await;

    keeping.expect("the page is kept");
    let found = cache.find(&key).await.expect("the cache is readable");
    assert_eq!(found, Some(Verdict::Compliant { key }));
}

#[tokio::test]
async fn reads_a_refusal_kept_without_its_signer_s_issuer_as_signed_by_that_identity() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let denial = Denial {
        judged: Some(Judged {
            repository: key.repository.clone(),
            artefact: key.artefact_digest.clone(),
            advisory_set: key.advisory_set_version,
        }),
        ..Denial::mint(
            "signed".to_owned(),
            "alice".to_owned(),
            OffsetDateTime::from_unix_timestamp(1_796_400_000).expect("a valid instant"),
        )
    };
    let reference = denial.reference.as_str().to_owned();
    let cache = PostgresVerdictCache::new(pool.clone());
    cache
        .keep(
            &Verdict::NonCompliant {
                key: key.clone(),
                denial: Box::new(denial),
            },
            None,
        )
        .await
        .expect("the refusal is kept");
    sqlx::query(
        "UPDATE denial SET signature = 'signed-by-untrusted', signature_signer = 'ci@example.com'
          WHERE ref = $1",
    )
    .bind(&reference)
    .execute(
        &PgPool::connect(
            &std::env::var("VAUBAN_MIGRATION_DATABASE_URL").unwrap_or_else(|_| {
                "postgres://vauban_migration:migration_pw@localhost:5432/vauban".to_owned()
            }),
        )
        .await
        .expect("the migration role connects"),
    )
    .await
    .expect("the denial is kept as an older release keeps it");

    let Some(Verdict::NonCompliant { denial, .. }) = cache.find(&key).await.unwrap() else {
        panic!("the refusal is found");
    };

    assert_eq!(
        denial.signature,
        Some(SignatureShortfall::SignedByUntrusted {
            identity: "ci@example.com".to_owned(),
            issuer: None,
        })
    );
}

#[tokio::test]
async fn a_denial_keeps_the_algorithm_not_accepted_behind_it() {
    let pool = pool().await;
    let cache = PostgresVerdictCache::new(pool.clone());
    let algorithm = || "ecdsa-p256".to_owned();
    for shortfall in [
        SignatureShortfall::AlgorithmNotAccepted {
            algorithm: algorithm(),
        },
        SignatureShortfall::LogAlgorithmNotAccepted {
            algorithm: algorithm(),
        },
        SignatureShortfall::AlgorithmNotKnown,
    ] {
        let key = key_of_a_new_artefact(&pool).await;
        let verdict = Verdict::NonCompliant {
            key: key.clone(),
            denial: Box::new(Denial {
                signature: Some(shortfall),
                ..denial()
            }),
        };
        cache.keep(&verdict, None).await.unwrap();
        assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
    }
}

#[tokio::test]
async fn a_denial_keeps_the_kind_of_rule_that_refused() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(Denial {
            kind: Some(RefusalKind::AdvisoryData),
            ..denial()
        }),
    };

    cache.keep(&verdict, None).await.unwrap();

    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn a_denial_keeps_why_a_licence_refused_it_and_the_licence_as_read() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(Denial {
            advisory: None,
            kind: Some(RefusalKind::Licence),
            licence: Some(LicenceShortfall::NotAllowed {
                expression: "GPL-3.0-only".to_owned(),
            }),
            ..denial()
        }),
    };

    cache.keep(&verdict, None).await.unwrap();

    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn a_denial_keeps_that_the_version_behind_it_could_not_be_compared() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(Denial {
            is_version_compared: Some(false),
            ..denial()
        }),
    };

    cache.keep(&verdict, None).await.unwrap();

    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn a_denial_keeps_that_the_source_of_its_finding_states_no_severity() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(Denial {
            is_severity_stated: Some(false),
            ..denial()
        }),
    };

    cache.keep(&verdict, None).await.unwrap();

    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn a_denial_keeps_that_the_source_of_its_finding_states_no_score() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let verdict = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(Denial {
            is_score_stated: Some(false),
            ..denial()
        }),
    };

    cache.keep(&verdict, None).await.unwrap();

    assert_eq!(cache.find(&key).await.unwrap(), Some(verdict));
}

#[tokio::test]
async fn a_provenance_shortfall_kept_before_it_named_what_is_required_reads_as_requiring_nothing() {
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
    sqlx::query(
        "UPDATE denial SET provenance = '{\"shortfall\": \"none-attached\"}' WHERE ref = $1",
    )
    .bind(denial.reference.as_str())
    .execute(&as_the_migration_role().await)
    .await
    .expect("a shortfall is kept as an earlier release kept it");

    let found = PostgresDenials::new(pool)
        .find(denial.reference.as_str())
        .await
        .unwrap();

    assert_eq!(
        found.and_then(|denial| denial.provenance),
        Some(ProvenanceShortfall::NoneAttached {
            is_upstream_to_ask: false,
            required_builder: None,
            required_source: None,
        })
    );
}

/// Connected as the role that may change what is kept, as an upgrade does.
async fn as_the_migration_role() -> PgPool {
    let url = std::env::var("VAUBAN_MIGRATION_DATABASE_URL").unwrap_or_else(|_| {
        "postgres://vauban_migration:migration_pw@localhost:5432/vauban".to_owned()
    });
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

#[tokio::test]
async fn an_artefact_was_judged_once_a_verdict_is_kept_for_it_in_that_repository_under_any_key() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    let on_newer_provenance = VerdictKey {
        provenance_revision: key.provenance_revision + 1,
        ..key.clone()
    };
    let elsewhere = VerdictKey {
        repository: format!("{}-mirror", key.repository),
        ..key.clone()
    };
    let asked = [on_newer_provenance, elsewhere];
    let before = cache.ever_judged_among(&asked).await.unwrap();

    cache.keep(&Verdict::Compliant { key }, None).await.unwrap();

    let after = cache.ever_judged_among(&asked).await.unwrap();
    assert_eq!((before, after), (vec![false; 2], vec![true, false]));
}

/// `verdict` kept as judged on a signed SBOM's claims.
async fn kept_on_claims(cache: &PostgresVerdictCache, verdict: Verdict) {
    let kept = KeptVerdict {
        verdict,
        valid_until: None,
        is_judged_on_claims: true,
    };
    cache
        .keep_among(&[kept])
        .await
        .expect("the verdict is kept");
}

fn in_the_next_advisory_set(key: &VerdictKey) -> VerdictKey {
    VerdictKey {
        advisory_set_version: key.advisory_set_version + 1,
        ..key.clone()
    }
}

#[tokio::test]
async fn a_verdict_judged_on_claims_is_found_while_its_advisory_set_is_in_force() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    kept_on_claims(&cache, Verdict::Compliant { key: key.clone() }).await;

    let found = cache.find(&key).await.expect("the cache is readable");

    assert_eq!(found, Some(Verdict::Compliant { key }));
}

#[tokio::test]
async fn a_verdict_judged_on_claims_is_not_found_once_another_advisory_set_is_in_force() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    kept_on_claims(&cache, Verdict::Compliant { key: key.clone() }).await;

    let found = cache.find(&in_the_next_advisory_set(&key)).await;

    assert_eq!(found.expect("the cache is readable"), None);
}

#[tokio::test]
async fn a_page_finds_no_verdict_judged_on_claims_once_another_advisory_set_is_in_force() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    kept_on_claims(&cache, Verdict::Compliant { key: key.clone() }).await;

    let found = cache.find_among(&[in_the_next_advisory_set(&key)]).await;

    assert_eq!(found.expect("the cache is readable"), [None]);
}

#[tokio::test]
async fn states_no_verdict_judged_on_claims_once_another_advisory_set_is_in_force() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    kept_on_claims(&cache, Verdict::Compliant { key: key.clone() }).await;

    let states = cache.states(&[in_the_next_advisory_set(&key)]).await;

    assert_eq!(states.expect("the cache is readable"), [None]);
}

#[tokio::test]
async fn a_verdict_judged_on_claims_in_a_newer_advisory_set_replaces_the_one_kept_before() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    kept_on_claims(&cache, Verdict::Compliant { key: key.clone() }).await;
    let newer = in_the_next_advisory_set(&key);

    kept_on_claims(&cache, refused(&newer)).await;

    let found = cache.find(&newer).await.expect("the cache is readable");
    assert!(
        matches!(found, Some(Verdict::NonCompliant { .. })),
        "{found:?}"
    );
}

#[tokio::test]
async fn a_verdict_not_judged_on_claims_is_found_whatever_advisory_set_is_in_force() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    let cache = PostgresVerdictCache::new(pool);
    cache
        .keep(&Verdict::Compliant { key: key.clone() }, None)
        .await
        .expect("the verdict is kept");

    let found = cache.find(&in_the_next_advisory_set(&key)).await;

    assert!(found.expect("the cache is readable").is_some());
}
