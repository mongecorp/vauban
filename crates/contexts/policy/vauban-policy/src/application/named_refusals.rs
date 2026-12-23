//! A promotion's refusal, its rule's author named as they sign in.

use time::OffsetDateTime;
use uuid::Uuid;
use vauban_identity_contract::PrincipalNames;
use vauban_policy_contract::{PromotionDecision, PromotionGate, PromotionPreview};
use vauban_storage::contract::Digest;

use super::author_names::{AuthorNames, author_names};

/// What policy decides of a promotion, each refusal naming who set its rule.
pub struct NamedRefusals<J, N> {
    judging: J,
    names: N,
}

impl<J, N: PrincipalNames> NamedRefusals<J, N> {
    pub fn new(judging: J, names: N) -> Self {
        Self { judging, names }
    }

    /// `decision`, a refusal naming who set its rule; unnamed when the name cannot be read, since
    /// the refusal stands either way.
    async fn named(&self, decision: PromotionDecision) -> PromotionDecision {
        let PromotionDecision::Refuse(mut refusal) = decision else {
            return decision;
        };
        let author = [refusal.rule_author.as_str()];
        let names = match author_names(&self.names, author).await {
            Ok(names) => names,
            Err(error) => {
                tracing::warn!(%error, "who set a refused promotion's rule could not be named");
                AuthorNames::unread(author)
            }
        };
        refusal.rule_author_name = names.of(&refusal.rule_author);
        PromotionDecision::Refuse(refusal)
    }
}

impl<J: PromotionGate, N: PrincipalNames> PromotionGate for NamedRefusals<J, N> {
    async fn on_promotion(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        arriving_with: Option<&Digest>,
    ) -> PromotionDecision {
        let decided = self
            .judging
            .on_promotion(repository, authority, digest, pushed_at, arriving_with)
            .await;
        self.named(decided).await
    }
}

impl<J: PromotionPreview, N: PrincipalNames> PromotionPreview for NamedRefusals<J, N> {
    async fn foresee_promotion(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        arriving_with: Option<&Digest>,
    ) -> PromotionDecision {
        let foreseen = self
            .judging
            .foresee_promotion(repository, authority, digest, pushed_at, arriving_with)
            .await;
        self.named(foreseen).await
    }
}
