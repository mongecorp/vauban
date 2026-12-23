//! A promotion's refusal names who set its rule as they sign in, and stands when the name cannot be
//! read.

use std::collections::HashMap;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_identity_contract::{IdentityError, PrincipalId, PrincipalNames};
use vauban_policy::application::NamedRefusals;
use vauban_policy_contract::{
    DenialReference, PromotionDecision, PromotionGate, PromotionPreview, Refusal, RefusalKind,
};
use vauban_storage::contract::Digest;

const DIGEST: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";

fn dana() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(9))
}

/// A principal the install no longer holds.
fn removed() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::from_u128(11))
}

fn refusal_set_by(author: PrincipalId) -> Refusal {
    Refusal {
        kind: RefusalKind::NonCompliant,
        reference: DenialReference::new("dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6".to_owned()),
        rule: "no-critical".to_owned(),
        rule_author: author.as_uuid().to_string(),
        rule_author_name: None,
        rule_modified_at: datetime!(2026-12-01 09:00 UTC),
        advisory: None,
        component: None,
        path: None,
        explanation: None,
    }
}

/// Policy deciding `decision` of every promotion, and of every preview.
struct Deciding(PromotionDecision);

impl PromotionGate for Deciding {
    async fn on_promotion(
        &self,
        _: &str,
        _: Uuid,
        _: &Digest,
        _: OffsetDateTime,
        _: Option<&Digest>,
    ) -> PromotionDecision {
        self.0.clone()
    }
}

impl PromotionPreview for Deciding {
    async fn foresee_promotion(
        &self,
        _: &str,
        _: Uuid,
        _: &Digest,
        _: OffsetDateTime,
        _: Option<&Digest>,
    ) -> PromotionDecision {
        self.0.clone()
    }
}

/// The principals the install holds: dana alone.
struct Directory;

impl PrincipalNames for Directory {
    async fn names(
        &self,
        principals: &[PrincipalId],
    ) -> Result<HashMap<PrincipalId, String>, IdentityError> {
        Ok(principals
            .iter()
            .filter(|principal| **principal == dana())
            .map(|principal| (*principal, "dana".to_owned()))
            .collect())
    }
}

/// Identity, unreachable.
struct Unreachable;

impl PrincipalNames for Unreachable {
    async fn names(
        &self,
        _: &[PrincipalId],
    ) -> Result<HashMap<PrincipalId, String>, IdentityError> {
        Err(IdentityError::Unavailable("identity is down".into()))
    }
}

async fn promoting<N: PrincipalNames>(decision: PromotionDecision, names: N) -> PromotionDecision {
    let digest: Digest = DIGEST.parse().expect("a digest");
    NamedRefusals::new(Deciding(decision), names)
        .on_promotion(
            "releases/app",
            Uuid::nil(),
            &digest,
            OffsetDateTime::now_utc(),
            None,
        )
        .await
}

fn named(decision: PromotionDecision) -> Option<String> {
    match decision {
        PromotionDecision::Refuse(refusal) => refusal.rule_author_name,
        other => panic!("a refusal, not {other:?}"),
    }
}

#[tokio::test]
async fn names_who_set_the_rule_a_promotion_is_refused_by() {
    let decided = promoting(PromotionDecision::Refuse(refusal_set_by(dana())), Directory).await;

    assert_eq!(named(decided), Some("dana".to_owned()));
}

#[tokio::test]
async fn names_no_one_when_the_rule_s_author_was_removed() {
    let decided = promoting(
        PromotionDecision::Refuse(refusal_set_by(removed())),
        Directory,
    )
    .await;

    assert_eq!(named(decided), None);
}

#[tokio::test]
async fn still_refuses_without_a_name_when_names_cannot_be_read() {
    let decided = promoting(
        PromotionDecision::Refuse(refusal_set_by(dana())),
        Unreachable,
    )
    .await;

    assert_eq!(decided, PromotionDecision::Refuse(refusal_set_by(dana())));
}

#[tokio::test]
async fn names_who_set_the_rule_a_promotion_would_be_refused_by() {
    let digest: Digest = DIGEST.parse().expect("a digest");
    let foreseen = NamedRefusals::new(
        Deciding(PromotionDecision::Refuse(refusal_set_by(dana()))),
        Directory,
    )
    .foresee_promotion(
        "releases/app",
        Uuid::nil(),
        &digest,
        OffsetDateTime::now_utc(),
        None,
    )
    .await;

    assert_eq!(named(foreseen), Some("dana".to_owned()));
}

#[tokio::test]
async fn leaves_a_promotion_policy_allows_as_it_is() {
    let decided = promoting(PromotionDecision::Promote, Directory).await;

    assert_eq!(decided, PromotionDecision::Promote);
}
