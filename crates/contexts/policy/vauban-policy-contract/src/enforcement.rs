use std::future::Future;

use time::OffsetDateTime;
use uuid::Uuid;
use vauban_storage_contract::Digest;

/// Policy as the registry asks it, at the points where an artefact may be refused.
pub trait Enforcement: Send + Sync {
    /// What to do with a pull of `digest`, pushed when `pushed` says, from a repository that
    /// enforces policy, governed by `authority`.
    fn on_pull(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed: &impl PushTime,
    ) -> impl Future<Output = PullDecision> + Send;
}

/// When the manifest pulled was pushed into the repository holding it, read only when asked; none
/// when it cannot be read.
pub trait PushTime: Send + Sync {
    fn pushed_at(&self) -> impl Future<Output = Option<OffsetDateTime>> + Send;
}

impl PushTime for OffsetDateTime {
    async fn pushed_at(&self) -> Option<OffsetDateTime> {
        Some(*self)
    }
}

/// Policy as the registry asks it before an artefact enters a repository, failing closed.
pub trait PromotionGate: Send + Sync {
    /// Whether `digest`, pushed at `pushed_at`, may enter `repository`, governed by `authority`.
    fn on_promotion(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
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
    /// Refused because policy could not be asked.
    RefuseUnavailable,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalKind {
    NonCompliant,
}

/// A refusal's permanent address, `dn_…`, minted by Vauban.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DenialReference(String);

impl DenialReference {
    pub fn new(reference: String) -> Self {
        Self(reference)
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
        pushed: &impl PushTime,
    ) -> PullDecision {
        (**self)
            .on_pull(repository, authority, digest, pushed)
            .await
    }
}
