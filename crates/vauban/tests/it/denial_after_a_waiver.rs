//! A denial whose finding is waived reads as superseded at once, whatever verdicts are kept.

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_policy::application::port::{DenialAccess, DenialAccessError, Waivers};
use vauban_policy::application::{CurrentOutcome, KeptOrForeseen, Standing, read_denial};
use vauban_policy::domain::{Waiver, WaiverRequest, WaiverScope};
use vauban_policy::infrastructure::postgres::{
    PostgresDenials, PostgresVerdictCache, PostgresWaivers,
};
use vauban_policy_contract::PullDecision;
use vauban_registry::contract::{ArtefactPlacements, Placement, PlacementsError};
use vauban_storage::contract::Digest;

use crate::own_database::OwnDatabase;
use crate::unlisted_advisories::{
    ADVISED_AGAINST_LEFT_PAD, AUTHORITY, REPOSITORY, advisory, critical_is_refused,
    holding_left_pad, judging, keys, maintained, pulled,
};

/// Anyone may read, and nobody may waive.
struct Readable;

impl DenialAccess for Readable {
    async fn may_read(&self, _: &Caller, _: Option<Uuid>) -> Result<bool, DenialAccessError> {
        Ok(true)
    }

    async fn may_waive(&self, _: &Caller, _: Uuid) -> Result<bool, DenialAccessError> {
        Ok(false)
    }
}

/// Every artefact is held in the one repository here.
struct Held;

impl ArtefactPlacements for Held {
    async fn readable(&self, _: &Caller, _: &Digest) -> Result<Vec<Placement>, PlacementsError> {
        Ok(vec![Placement {
            repository: REPOSITORY.to_owned(),
            authority: AUTHORITY,
            media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
            tags: Vec::new(),
            is_released: false,
            pushed_at: OffsetDateTime::now_utc(),
            aged_from: OffsetDateTime::now_utc(),
            package: None,
        }])
    }
}

/// An image refused for a critical finding, on an install of its own.
struct Refused {
    database: OwnDatabase,
    pool: PgPool,
    image: Digest,
    denial: String,
}

impl Refused {
    async fn for_a_critical_finding() -> Self {
        let database = OwnDatabase::migrated().await;
        let pool = database.pool().await;
        maintained(
            &database,
            &[advisory(ADVISED_AGAINST_LEFT_PAD, "left-pad")],
            &[],
        );
        critical_is_refused(&pool).await;
        let image = holding_left_pad(&pool).await;
        let PullDecision::Refuse(refusal) = pulled(&pool, &image).await else {
            panic!("a critical finding refuses the pull");
        };
        Self {
            database,
            pool,
            image,
            denial: refusal.reference.as_str().to_owned(),
        }
    }

    async fn waived(&self) {
        let now = OffsetDateTime::now_utc();
        let request = WaiverRequest {
            advisory: ADVISED_AGAINST_LEFT_PAD.to_owned(),
            scope: WaiverScope::Artefact {
                artefact: self.image.to_string(),
            },
            authority: AUTHORITY,
            justification: "Not reachable from the service".to_owned(),
            expires_at: now + Duration::days(7),
        };
        let waiver = Waiver::grant(request, now).expect("a justified waiver");
        PostgresWaivers::new(self.pool.clone())
            .keep(&waiver, PrincipalId::from_uuid(Uuid::now_v7()))
            .await
            .expect("the waiver is kept");
    }

    async fn standing(&self) -> Option<Standing> {
        let verdicts = KeptOrForeseen {
            keys: keys(&self.pool),
            cache: PostgresVerdictCache::new(self.pool.clone()),
            placements: Held,
            judging: judging(&self.pool),
        };
        let denials = PostgresDenials::new(self.pool.clone());
        let caller = Caller::anonymous();
        let read = read_denial(&denials, &Readable, &verdicts, &caller, &self.denial);
        let read = read.await.expect("the denial is readable");
        read.expect("the denial is kept").standing
    }

    async fn is_superseded_as_compliant(&self) -> bool {
        matches!(
            self.standing().await,
            Some(Standing::Superseded(current)) if current.outcome == CurrentOutcome::Compliant
        )
    }
}

#[tokio::test]
async fn a_denial_stands_until_its_finding_is_waived() {
    let refused = Refused::for_a_critical_finding().await;

    assert!(matches!(
        refused.standing().await,
        Some(Standing::Stands(_))
    ));
}

#[tokio::test]
async fn a_denial_is_superseded_right_after_its_waiver_though_the_refusal_is_still_kept() {
    let refused = Refused::for_a_critical_finding().await;

    refused.waived().await;

    assert!(refused.is_superseded_as_compliant().await);
}

#[tokio::test]
async fn a_waived_denial_is_superseded_though_no_verdict_is_kept() {
    let refused = Refused::for_a_critical_finding().await;
    refused.waived().await;
    refused
        .database
        .as_superuser("DELETE FROM vauban.verdict")
        .await;

    assert!(refused.is_superseded_as_compliant().await);
}

#[tokio::test]
async fn a_waived_denial_is_superseded_once_the_image_is_judged_again() {
    let refused = Refused::for_a_critical_finding().await;
    refused.waived().await;
    assert_eq!(
        pulled(&refused.pool, &refused.image).await,
        PullDecision::Serve
    );

    assert!(refused.is_superseded_as_compliant().await);
}

#[tokio::test]
async fn reading_a_waived_denial_keeps_no_verdict() {
    let refused = Refused::for_a_critical_finding().await;
    refused.waived().await;
    let kept = || async {
        let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM verdict")
            .fetch_one(&refused.pool)
            .await
            .expect("the verdicts are readable");
        kept
    };
    let before = kept().await;

    refused.standing().await;

    assert_eq!(kept().await, before);
}
