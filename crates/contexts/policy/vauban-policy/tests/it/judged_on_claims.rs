//! The artefacts whose latest verdict in a repository was judged on the SBOM their publisher
//! signed, as PostgreSQL keeps them.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_policy::application::port::{KeptVerdict, VerdictCache};
use vauban_policy::domain::{Verdict, VerdictKey};
use vauban_policy::infrastructure::postgres::{PostgresJudgedOnClaims, PostgresVerdictCache};
use vauban_policy_contract::{ArtefactsJudgedOnClaims, JudgedOnClaims};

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

async fn judged(pool: &PgPool, key: &VerdictKey, is_judged_on_claims: bool) {
    PostgresVerdictCache::new(pool.clone())
        .keep_among(&[KeptVerdict {
            verdict: Verdict::Compliant { key: key.clone() },
            valid_until: None,
            is_judged_on_claims,
        }])
        .await
        .expect("the verdict is kept");
}

/// Those named among the artefacts `keys` name.
async fn named_among(pool: &PgPool, keys: &[&VerdictKey]) -> Vec<JudgedOnClaims> {
    let mut named: Vec<JudgedOnClaims> = PostgresJudgedOnClaims::new(pool.clone())
        .judged_on_claims()
        .await
        .expect("the verdicts are readable")
        .into_iter()
        .filter(|judged| keys.iter().any(|key| key.artefact_digest == judged.digest))
        .collect();
    named.sort_by(|a, b| a.repository.cmp(&b.repository));
    named
}

fn judged_on_claims_in(key: &VerdictKey) -> JudgedOnClaims {
    JudgedOnClaims {
        repository: key.repository.clone(),
        digest: key.artefact_digest.clone(),
    }
}

#[tokio::test]
async fn names_an_artefact_whose_latest_verdict_was_judged_on_claims() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    judged(&pool, &key, true).await;

    assert_eq!(
        named_among(&pool, &[&key]).await,
        vec![judged_on_claims_in(&key)]
    );
}

#[tokio::test]
async fn never_names_an_artefact_judged_on_its_own_composition() {
    let pool = pool().await;
    let key = key_of_a_new_artefact(&pool).await;
    judged(&pool, &key, false).await;

    assert_eq!(named_among(&pool, &[&key]).await, Vec::new());
}

#[tokio::test]
async fn never_names_an_artefact_judged_on_its_own_composition_since() {
    let pool = pool().await;
    let on_claims = key_of_a_new_artefact(&pool).await;
    let since = VerdictKey {
        artefact_facts_version: 4,
        ..on_claims.clone()
    };
    judged(&pool, &on_claims, true).await;
    judged(&pool, &since, false).await;

    assert_eq!(named_among(&pool, &[&on_claims]).await, Vec::new());
}

#[tokio::test]
async fn names_an_artefact_once_in_each_repository_it_was_judged_on_claims_in() {
    let pool = pool().await;
    let in_app = key_of_a_new_artefact(&pool).await;
    let in_mirror = VerdictKey {
        repository: "team/mirror".to_owned(),
        ..in_app.clone()
    };
    let again_in_app = VerdictKey {
        policy_version: 6,
        ..in_app.clone()
    };
    judged(&pool, &in_app, true).await;
    judged(&pool, &again_in_app, true).await;
    judged(&pool, &in_mirror, true).await;

    assert_eq!(
        named_among(&pool, &[&in_app]).await,
        vec![
            judged_on_claims_in(&in_app),
            judged_on_claims_in(&in_mirror)
        ]
    );
}
