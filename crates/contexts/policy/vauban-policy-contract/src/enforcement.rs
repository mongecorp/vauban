use std::future::Future;
use std::time::Duration;

use time::OffsetDateTime;
use uuid::Uuid;
use vauban_storage_contract::Digest;

/// Policy as the registry asks it, at the points where an artefact may be refused.
pub trait Enforcement: Send + Sync {
    /// What to do with a pull of `digest`, which `pulled` tells more of, from a repository that
    /// enforces policy, governed by `authority`.
    fn on_pull(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pulled: &impl PulledArtefact,
    ) -> impl Future<Output = PullDecision> + Send;
}

/// What the registry knows of the artefact pulled, each read only when asked.
pub trait PulledArtefact: Send + Sync {
    /// When it was pushed into the repository holding it; none when that cannot be read.
    fn pushed_at(&self) -> impl Future<Output = Option<OffsetDateTime>> + Send;

    /// Whether it only lists images, each judged on its own pull; false when that cannot be read.
    fn is_an_index(&self) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }
}

impl PulledArtefact for OffsetDateTime {
    async fn pushed_at(&self) -> Option<OffsetDateTime> {
        Some(*self)
    }
}

/// Policy as the registry asks it before an artefact enters a repository, failing closed.
pub trait PromotionGate: Send + Sync {
    /// Whether `digest`, pushed at `pushed_at`, may enter `repository`, governed by `authority`;
    /// `arriving_with` is the index the promotion brings into `repository` listing it, judged as
    /// held there.
    fn on_promotion(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        arriving_with: Option<&Digest>,
    ) -> impl Future<Output = PromotionDecision> + Send;
}

/// What policy would decide of a promotion now, recording nothing: what a preview asks.
pub trait PromotionPreview: Send + Sync {
    fn foresee_promotion(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        arriving_with: Option<&Digest>,
    ) -> impl Future<Output = PromotionDecision> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromotionDecision {
    Promote,
    Refuse(Refusal),
    /// Refused because the artefact cannot be judged yet.
    RefuseUnevaluable(Unevaluable),
    /// Refused because policy could not be asked.
    RefuseUnavailable,
}

/// Why an artefact cannot be judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unevaluable {
    CompositionUnknown,
    CompositionNotRecorded,
    FindingsNotMatched,
    AttachmentsNotRead,
    CompositionGivenUp,
    MatchingGivenUp,
    CompositionPartial,
    ProvenanceUnverifiable,
    PolicyInputsUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullDecision {
    Serve,
    Refuse(Refusal),
    /// Served under a verdict that could not judge it: recorded and counted, never refused.
    ServeUnevaluated,
    /// Refused because no verdict could be reached in time: it is being judged, so a retry passes.
    RefuseUnjudged,
    /// Refused because its composition is not recorded yet: a retry passes once it is.
    RefuseCompositionNotRecorded,
    /// Refused because evaluating it failed for good at that step: no retry passes until an
    /// operator acts.
    RefuseGivenUp(EvaluationStep),
    /// Refused because policy could not be asked.
    RefuseUnavailable,
}

/// What evaluating an artefact takes before a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvaluationStep {
    Composition,
    Matching,
}

impl PullDecision {
    /// Why policy has not decided the pull yet; none once it has.
    pub fn undecided(&self) -> Option<Undecided> {
        match self {
            Self::RefuseUnjudged | Self::RefuseCompositionNotRecorded => {
                Some(Undecided::BeingEvaluated)
            }
            Self::RefuseGivenUp(step) => Some(Undecided::GivenUp(*step)),
            Self::RefuseUnavailable => Some(Undecided::PolicyUnavailable),
            Self::Serve | Self::Refuse(_) | Self::ServeUnevaluated => None,
        }
    }
}

/// Why policy has not decided a pull.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undecided {
    BeingEvaluated,
    GivenUp(EvaluationStep),
    PolicyUnavailable,
}

impl Undecided {
    /// How long a client waits before asking again; none where no retry passes.
    pub fn retry_after(self) -> Option<Duration> {
        match self {
            Self::BeingEvaluated => Some(Duration::from_secs(5)),
            Self::GivenUp(_) => None,
            Self::PolicyUnavailable => Some(Duration::from_secs(30)),
        }
    }
}

/// Why an artefact may not pass, in the shape every refusal takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub kind: RefusalKind,
    pub reference: DenialReference,
    pub rule: String,
    /// Who last changed the rule, as policy keeps them.
    pub rule_author: String,
    /// The name that author signs in with now; absent when their principal was removed, when
    /// the name could not be read, or where it was not asked for.
    pub rule_author_name: Option<String>,
    pub rule_modified_at: OffsetDateTime,
    /// The finding behind the refusal, where its rule judged one: absent for a rule about the
    /// artefact as a whole, and `advisory` absent for a licence.
    pub advisory: Option<String>,
    pub component: Option<String>,
    pub path: Option<String>,
    /// What a client is told of it beyond its rule, and what clears it; none where nothing more
    /// is worded.
    pub explanation: Option<Box<str>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalKind {
    NonCompliant,
    /// For want of a signature or a provenance: one attached to the artefact could clear it.
    Unattested,
}

/// A refusal's permanent address, `dn_…`, minted by Vauban.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DenialReference(Box<str>);

impl DenialReference {
    pub fn new(reference: String) -> Self {
        Self(reference.into_boxed_str())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<E: Enforcement> Enforcement for std::sync::Arc<E> {
    async fn on_pull(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pulled: &impl PulledArtefact,
    ) -> PullDecision {
        (**self)
            .on_pull(repository, authority, digest, pulled)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pull_being_evaluated_is_undecided_and_retried_shortly() {
        let undecided = PullDecision::RefuseUnjudged.undecided();

        assert_eq!(
            undecided.map(|undecided| (undecided, undecided.retry_after())),
            Some((Undecided::BeingEvaluated, Some(Duration::from_secs(5))))
        );
    }

    #[test]
    fn a_pull_whose_composition_is_not_recorded_yet_is_undecided_and_retried_shortly() {
        let undecided = PullDecision::RefuseCompositionNotRecorded.undecided();

        assert_eq!(
            undecided.map(|undecided| (undecided, undecided.retry_after())),
            Some((Undecided::BeingEvaluated, Some(Duration::from_secs(5))))
        );
    }

    #[test]
    fn a_pull_whose_evaluation_was_given_up_on_is_undecided_with_no_retry() {
        let undecided = PullDecision::RefuseGivenUp(EvaluationStep::Matching).undecided();

        assert_eq!(
            undecided.map(|undecided| (undecided, undecided.retry_after())),
            Some((Undecided::GivenUp(EvaluationStep::Matching), None))
        );
    }

    #[test]
    fn a_pull_policy_cannot_be_asked_about_is_undecided_and_retried_later() {
        let undecided = PullDecision::RefuseUnavailable.undecided();

        assert_eq!(
            undecided.map(|undecided| (undecided, undecided.retry_after())),
            Some((Undecided::PolicyUnavailable, Some(Duration::from_secs(30))))
        );
    }

    #[test]
    fn a_pull_policy_refused_is_decided() {
        let refused = PullDecision::Refuse(Refusal {
            kind: RefusalKind::NonCompliant,
            reference: DenialReference::new("dn_1".to_owned()),
            rule: "no-critical".to_owned(),
            rule_author: "sam".to_owned(),
            rule_author_name: None,
            rule_modified_at: OffsetDateTime::UNIX_EPOCH,
            advisory: None,
            component: None,
            path: None,
            explanation: None,
        });

        assert_eq!(refused.undecided(), None);
    }

    #[test]
    fn a_pull_served_is_decided() {
        assert_eq!(
            (
                PullDecision::Serve.undecided(),
                PullDecision::ServeUnevaluated.undecided()
            ),
            (None, None)
        );
    }
}
