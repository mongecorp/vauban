use std::future::Future;

use time::OffsetDateTime;
use vauban_storage::contract::Digest;

/// Policy as the registry asks it, at the points where an artefact may be refused (D-23).
pub trait Enforcement: Send + Sync {
    /// What to do with a pull from a repository that enforces policy; never fails, since a pull
    /// fails open (VFR-18).
    fn on_pull(
        &self,
        repository: &str,
        digest: &Digest,
    ) -> impl Future<Output = PullDecision> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullDecision {
    Serve,
    Refuse(Refusal),
    /// Served without a verdict to judge it by: recorded and counted, never refused.
    ServeUnevaluated,
}

/// Why an artefact may not pass, in the shape SAD §8.6 gives every refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub kind: RefusalKind,
    pub reference: DenialReference,
    pub rule: String,
    pub rule_author: String,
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
    async fn on_pull(&self, repository: &str, digest: &Digest) -> PullDecision {
        (**self).on_pull(repository, digest).await
    }
}
