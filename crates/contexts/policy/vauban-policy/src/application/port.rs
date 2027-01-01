use std::collections::HashSet;
use std::future::Future;
use vauban_provenance::contract::{ProvenanceRead, SignatureStanding};

use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_policy_contract::{HeldArtefact, VerdictState, WantedVerdict};
use vauban_registry::contract::{Holding, HoldingCursor};
use vauban_storage::contract::Digest;

use vauban_policy_contract::{
    EnforcedRepositoryJudging, PolicyPreviewPage, PreviewUnavailable, ReleasedJudging,
    VerdictInputsChanged,
};

use super::{
    DraftImpact, DraftPreviewError, JudgingError, PreviewProgress, Rejudged, RejudgingError,
    WaiverError,
};
use vauban_intel::contract::PublishedFinding;

use crate::domain::{
    Decision, Denial, DenialRef, IndexProvenances, InheritedPolicy, JudgedFinding, Policy,
    RegisteredWaiver, SuppliedComposition, SupplyStanding, UnevaluableReason, Verdict, VerdictKey,
    Waiver,
};

/// Where verdicts are cached under their key: safe to be absent, since a miss computes.
pub trait VerdictCache: Send + Sync {
    fn find(
        &self,
        key: &VerdictKey,
    ) -> impl Future<Output = Result<Option<Verdict>, VerdictCacheError>> + Send;

    /// Whether the artefact was ever judged for the repository, under this key or another.
    fn ever_judged(
        &self,
        key: &VerdictKey,
    ) -> impl Future<Output = Result<bool, VerdictCacheError>> + Send;

    /// What `ever_judged` answers for each of a page of keys, in the order asked.
    fn ever_judged_among(
        &self,
        keys: &[VerdictKey],
    ) -> impl Future<Output = Result<Vec<bool>, VerdictCacheError>> + Send {
        async move {
            let mut judged = Vec::with_capacity(keys.len());
            for key in keys {
                judged.push(self.ever_judged(key).await?);
            }
            Ok(judged)
        }
    }

    /// Keeps a verdict, found until `valid_until` when a waiver or a time rule bounds it, unless
    /// one already kept under its key still holds; answers the one kept.
    fn keep(
        &self,
        verdict: &Verdict,
        valid_until: Option<OffsetDateTime>,
    ) -> impl Future<Output = Result<Verdict, VerdictCacheError>> + Send;

    /// What `find` answers for each of a page of keys, in the order asked. An adapter overrides it to
    /// read the page at once.
    fn find_among(
        &self,
        keys: &[VerdictKey],
    ) -> impl Future<Output = Result<Vec<Option<Verdict>>, VerdictCacheError>> + Send {
        async move {
            let mut found = Vec::with_capacity(keys.len());
            for key in keys {
                found.push(self.find(key).await?);
            }
            Ok(found)
        }
    }

    /// Keeps each of a page of verdicts as `keep` does. An adapter overrides it to keep the page at
    /// once.
    fn keep_among(
        &self,
        verdicts: &[KeptVerdict],
    ) -> impl Future<Output = Result<Vec<Verdict>, VerdictCacheError>> + Send {
        async move {
            let mut held = Vec::with_capacity(verdicts.len());
            for kept in verdicts {
                held.push(self.keep(&kept.verdict, kept.valid_until).await?);
            }
            Ok(held)
        }
    }
}

/// A verdict to keep, found until `valid_until` when a waiver or a time rule bounds it.
#[derive(Debug, Clone, PartialEq)]
pub struct KeptVerdict {
    pub verdict: Verdict,
    pub valid_until: Option<OffsetDateTime>,
    /// Judged on a signed SBOM's claims: found only while its advisory set is the one in force.
    pub is_judged_on_claims: bool,
}

/// The states of the verdicts cached under many keys at once: none where none is cached.
pub trait CachedVerdictStates: Send + Sync {
    /// One per key, in the order asked.
    fn states(
        &self,
        keys: &[VerdictKey],
    ) -> impl Future<Output = Result<Vec<Option<VerdictState>>, VerdictCacheError>> + Send;
}

/// The verdicts asked for, each asked once at a time however many pages and replicas want it.
pub trait VerdictRequests: Send + Sync {
    /// Asks for the verdicts of the first `at_most` of `held` not asked for already, or asked for
    /// and given up on.
    fn want(
        &self,
        held: &[HeldArtefact],
        at_most: usize,
    ) -> impl Future<Output = Result<(), VerdictsUnasked>> + Send;

    /// Ends the requests answered, so that a later page may ask again.
    fn forget(
        &self,
        answered: &[WantedVerdict],
    ) -> impl Future<Output = Result<(), VerdictsUnasked>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the verdicts wanted cannot be recorded: {0}")]
pub struct VerdictsUnasked(#[source] pub Box<dyn std::error::Error + Send + Sync>);

#[derive(Debug, thiserror::Error)]
pub enum VerdictCacheError {
    #[error("the verdict cache is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Where the install's policy is kept, one version after another.
pub trait Policies: Send + Sync {
    /// The policy in force and its version: the default, at version 0, until one is kept.
    fn current(&self) -> impl Future<Output = Result<(i64, Policy), PoliciesError>> + Send;

    /// The version of the policy in force, without reading the policy: 0 until one is kept.
    fn current_version(&self) -> impl Future<Output = Result<i64, PoliciesError>> + Send;

    /// Keeps `policy` as the version after `superseded`, unless another took its place first.
    fn supersede(
        &self,
        superseded: i64,
        policy: &Policy,
    ) -> impl Future<Output = Result<i64, PoliciesError>> + Send;
}

/// The policy in force, as the declared repositories inherit it.
pub trait InheritedPolicies: Send + Sync {
    /// The policy and its version, as [`Policies::current`] answers them.
    fn current(&self)
    -> impl Future<Output = Result<(i64, InheritedPolicy), PoliciesError>> + Send;
}

/// Which declared repository a name is reached under.
pub trait ReachedRepositories: Send + Sync {
    /// The declared repository `name` is, or is reached under; none when it names none.
    fn authority_of(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<Uuid>, RepositoryNamesError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum PoliciesError {
    #[error("the policy changed meanwhile")]
    Superseded,
    #[error("the policy is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl<C: VerdictCache> VerdictCache for &C {
    async fn ever_judged(&self, key: &VerdictKey) -> Result<bool, VerdictCacheError> {
        (**self).ever_judged(key).await
    }

    async fn ever_judged_among(&self, keys: &[VerdictKey]) -> Result<Vec<bool>, VerdictCacheError> {
        (**self).ever_judged_among(keys).await
    }

    async fn find(&self, key: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        (**self).find(key).await
    }

    async fn keep(
        &self,
        verdict: &Verdict,
        valid_until: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        (**self).keep(verdict, valid_until).await
    }

    async fn find_among(
        &self,
        keys: &[VerdictKey],
    ) -> Result<Vec<Option<Verdict>>, VerdictCacheError> {
        (**self).find_among(keys).await
    }

    async fn keep_among(
        &self,
        verdicts: &[KeptVerdict],
    ) -> Result<Vec<Verdict>, VerdictCacheError> {
        (**self).keep_among(verdicts).await
    }
}

/// Where the key of an artefact's current verdict is read: every input's version as it stands.
pub trait VerdictKeys: Send + Sync {
    /// The key of `digest`'s verdict in `repository`, judged under `authority`'s trust.
    fn current(
        &self,
        repository: &str,
        authority: uuid::Uuid,
        digest: &Digest,
    ) -> impl Future<Output = Result<VerdictKey, VerdictKeysError>> + Send;

    /// `current` for each of a page of holdings, in the order asked. An adapter overrides it to read
    /// the page at once.
    fn current_among(
        &self,
        holdings: &[Holding],
    ) -> impl Future<Output = Result<Vec<VerdictKey>, VerdictKeysError>> + Send {
        async move {
            let mut keys = Vec::with_capacity(holdings.len());
            for holding in holdings {
                let key = self.current(&holding.repository, holding.authority, &holding.digest);
                keys.push(key.await?);
            }
            Ok(keys)
        }
    }

    /// The `signing_indexes` of `current`'s key, read again. An adapter overrides it to read only
    /// those.
    fn signing_indexes(
        &self,
        repository: &str,
        authority: uuid::Uuid,
        digest: &Digest,
    ) -> impl Future<Output = Result<String, VerdictKeysError>> + Send {
        async move {
            let key = self.current(repository, authority, digest).await?;
            Ok(key.signing_indexes)
        }
    }

    /// `signing_indexes` for each of a page of holdings, in the order asked.
    fn signing_indexes_among(
        &self,
        holdings: &[Holding],
    ) -> impl Future<Output = Result<Vec<String>, VerdictKeysError>> + Send {
        async move {
            let keys = self.current_among(holdings).await?;
            Ok(keys.into_iter().map(|key| key.signing_indexes).collect())
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VerdictKeysError {
    #[error("the verdict's inputs are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// The versions of the policy and of the waiver set, each 0 until it is first changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InForce {
    pub policy_version: i64,
    pub waiver_set_version: i64,
}

/// Where the versions of what policy itself judges by are read, both at once.
pub trait VersionsInForce: Send + Sync {
    fn in_force(&self) -> impl Future<Output = Result<InForce, VersionsInForceError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the versions in force are unavailable: {0}")]
pub struct VersionsInForceError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// The waiver register: every grant, revocation and lapse is a new waiver-set version, so a
/// verdict computed before it is unreachable.
pub trait Waivers: Send + Sync {
    /// The current waiver-set version: 0 before the first change.
    fn current_version(&self) -> impl Future<Output = Result<i64, WaiversError>> + Send;

    fn keep(
        &self,
        waiver: &Waiver,
        granted_by: PrincipalId,
    ) -> impl Future<Output = Result<i64, WaiversError>> + Send;

    fn revoke(
        &self,
        waiver: Uuid,
        revoked_by: PrincipalId,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<i64, WaiversError>> + Send;

    /// The waiver-set version and the waivers in force at `now` under it, read as one.
    fn current(
        &self,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<(i64, Vec<Waiver>), WaiversError>> + Send;

    /// The waivers in force at `now`: neither revoked nor lapsed nor expired.
    fn live(
        &self,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Vec<Waiver>, WaiversError>> + Send;

    /// Takes out every waiver expired by `now`, as one version; the waivers it took out.
    fn lapse(
        &self,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Vec<Waiver>, WaiversError>> + Send;

    /// The live waivers that lapse within `window` of `now`, to surface before they do.
    fn expiring_within(
        &self,
        now: OffsetDateTime,
        window: Duration,
    ) -> impl Future<Output = Result<Vec<Waiver>, WaiversError>> + Send;
}

/// What the waivers in force cover, which changes with the repository a finding is judged under.
pub trait WaiverSet: Send + Sync {
    /// Takes a new waiver-set version over the same waivers, and answers it.
    fn renew(&self) -> impl Future<Output = Result<i64, WaiversError>> + Send;
}

/// Which waivers of the register are read, and the order they come in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaiverListing {
    /// The next to expire first.
    InForce,
    /// Expired, lapsed or revoked, the last to end first.
    Ended,
}

/// A waiver's place in a [`WaiverListing`]: when it expires or ended, then its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaiverPlace {
    pub at: OffsetDateTime,
    pub id: Uuid,
}

/// How many waivers each [`WaiverListing`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaiverCounts {
    pub in_force: i64,
    pub ended: i64,
}

/// The waiver register as an auditor reads it: every waiver ever granted.
pub trait WaiverRegister: Send + Sync {
    /// The authorities waivers were ever granted in, each once.
    fn authorities(&self) -> impl Future<Output = Result<Vec<Uuid>, WaiversError>> + Send;

    /// At most `limit` waivers of `listing` at `now` granted in `authorities`, past `after` if given.
    fn page(
        &self,
        authorities: &[Uuid],
        listing: WaiverListing,
        now: OffsetDateTime,
        after: Option<WaiverPlace>,
        limit: i64,
    ) -> impl Future<Output = Result<Vec<RegisteredWaiver>, WaiversError>> + Send;

    /// How many waivers granted in `authorities` are in force at `now`, and how many have ended.
    fn counts(
        &self,
        authorities: &[Uuid],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<WaiverCounts, WaiversError>> + Send;

    /// The one waiver `id`, as the register keeps it.
    fn registered(
        &self,
        id: Uuid,
    ) -> impl Future<Output = Result<Option<RegisteredWaiver>, WaiversError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum WaiversError {
    #[error("no waiver in force has that id")]
    NotLive,
    #[error("the waivers are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// What is verified about where an artefact came from: its signature and its provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub signature: SignatureStanding,
    /// The declared repository whose trust judged the signatures, by name, where it is known.
    pub trusted_by: Option<String>,
    /// The index whose signature the artefact stands by, where its own does not count.
    pub signed_index: Option<String>,
    pub provenance: ProvenanceRead,
    /// The provenances of each index the repository holds listing the artefact.
    pub index_provenances: Vec<IndexProvenances>,
}

/// Where the signature and provenance verified for an artefact are read.
pub trait ProvenanceEvidence: Send + Sync {
    fn of(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
    ) -> impl Future<Output = Result<Evidence, ProvenanceEvidenceError>> + Send;

    /// `of`, with `arriving_with` counted among the indexes `repository` holds listing `digest`.
    /// An adapter that reads those indexes overrides it.
    fn of_arriving(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
        arriving_with: &Digest,
    ) -> impl Future<Output = Result<Evidence, ProvenanceEvidenceError>> + Send {
        let _ = arriving_with;
        self.of(digest, repository, authority)
    }

    /// Whether something attached to the artefact, or to an index `repository` holds listing it, is
    /// held and yet to be read.
    fn has_unread_attachments(
        &self,
        digest: &Digest,
        repository: &str,
    ) -> impl Future<Output = Result<bool, ProvenanceEvidenceError>> + Send;

    /// Whether something referring to the artefact, an SBOM supplied for it among them, or what is
    /// attached to that, is held and yet to be read. An adapter that reads referrers overrides it.
    fn has_unread_referrers(
        &self,
        digest: &Digest,
        repository: &str,
    ) -> impl Future<Output = Result<bool, ProvenanceEvidenceError>> + Send {
        let _ = (digest, repository);
        async { Ok(false) }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProvenanceEvidenceError {
    #[error("the provenance evidence is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// What an SBOM must claim to stand in for a composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claiming {
    /// A component Vauban compares, for an artefact it could not read.
    SomethingCompared,
    /// A component beside the artefact itself, compared or not, for one of a type nothing composes.
    SomethingInside,
}

/// What a signed SBOM supplied for an artefact Vauban does not know the components of holds, where
/// one stands in.
pub trait SignedSupply: Send + Sync {
    /// The first SBOM recorded for `digest` that `authority` trusts the signer of and that claims
    /// what is asked; none where no SBOM does.
    fn stand_in(
        &self,
        digest: &Digest,
        authority: Uuid,
        claiming: Claiming,
    ) -> impl Future<Output = Result<Option<StandIn>, SignedSupplyError>> + Send;
}

/// A signed SBOM standing in for a composition, and the findings its claims hold in `advisory_set`.
#[derive(Debug, Clone, PartialEq)]
pub struct StandIn {
    pub supplied: SuppliedComposition,
    pub findings: Vec<PublishedFinding>,
    pub advisory_set: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum SignedSupplyError {
    #[error("the signed supply is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Where denials are kept, each under its permanent reference.
pub trait Denials: Send + Sync {
    fn find(
        &self,
        reference: &str,
    ) -> impl Future<Output = Result<Option<Denial>, DenialsError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum DenialsError {
    #[error("the denials are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Who may read a denial: whoever may read the repository it was made in.
pub trait DenialAccess: Send + Sync {
    /// `authority` is `None` for a denial kept before authorities were recorded.
    fn may_read(
        &self,
        caller: &Caller,
        authority: Option<Uuid>,
    ) -> impl Future<Output = Result<bool, DenialAccessError>> + Send;

    fn may_waive(
        &self,
        caller: &Caller,
        authority: Uuid,
    ) -> impl Future<Output = Result<bool, DenialAccessError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum DenialAccessError {
    #[error("who may read the denial cannot be decided: {0}")]
    Undecidable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Judges again the artefacts, in each repository that enforces policy and holds them.
pub trait JudgeWhereEnforced: Send + Sync {
    fn judge_where_enforced(
        &self,
        artefacts: &[String],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Rejudged, RejudgingError>> + Send;
}

/// Judges the released artefacts among those whose findings changed, keeping those that became
/// non-compliant.
pub trait ReevaluateReleased: Send + Sync {
    fn reevaluate_released_among(
        &self,
        artefacts: &[String],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Rejudged, RejudgingError>> + Send;
}

/// Judges again one page of what repositories that enforce policy hold, after a change.
pub trait RejudgeHeld: Send + Sync {
    fn rejudge(
        &self,
        changed: &VerdictInputsChanged,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Rejudged, RejudgingError>> + Send;
}

/// Takes out every waiver expired by `now`: whether `reached`, the waiver whose expiry came, is
/// out of force after.
pub trait LapseWaivers: Send + Sync {
    fn lapse(
        &self,
        reached: Uuid,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, WaiverError>> + Send;
}

/// The verdicts past their end that no other has replaced.
pub trait ExpiredVerdicts: Send + Sync {
    /// Whether what was last left to be judged again still waits.
    fn are_awaited(&self) -> impl Future<Output = Result<bool, RejudgingError>> + Send;

    /// Ends now the verdicts an earlier release kept without knowing when time could change them,
    /// and answers how many.
    fn end_those_of_unknown_end(&self) -> impl Future<Output = Result<u64, RejudgingError>> + Send;

    /// The artefacts they were judged of, each once; but for those refused by a rule of
    /// `left_alone`.
    fn expired(
        &self,
        left_alone: &[String],
    ) -> impl Future<Output = Result<Vec<String>, RejudgingError>> + Send;
}

/// The refusals kept of what repositories hold.
pub trait KeptRefusals: Send + Sync {
    /// Ends each refusal of a holding recorded before it was pushed, and answers how many.
    fn end_those_before_the_push(
        &self,
        holdings: &[Holding],
    ) -> impl Future<Output = Result<u64, RejudgingError>> + Send;
}

/// Where the artefacts a re-judging could not judge are left, to be judged later.
pub trait UnjudgedArtefacts: Send + Sync {
    fn judge_later(
        &self,
        artefacts: &[String],
    ) -> impl Future<Output = Result<(), RejudgingError>> + Send;
}

/// Where the next page of a re-judging is asked for.
pub trait RejudgingPages: Send + Sync {
    fn continue_after(
        &self,
        next: &VerdictInputsChanged,
    ) -> impl Future<Output = Result<(), RejudgingError>> + Send;
}

/// Judges one page of what a repository that began enforcing policy already holds.
pub trait JudgeEnforcedRepository: Send + Sync {
    fn judge_enforced(
        &self,
        judging: &EnforcedRepositoryJudging,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Rejudged, RejudgingError>> + Send;
}

/// Judges the released artefacts again after the findings were rebuilt, a page at a time, keeping
/// those that became non-compliant.
pub trait JudgeReleased: Send + Sync {
    /// Starts a walk over every released artefact, stopping any in progress, and judges its first
    /// page.
    fn start_judging_released(
        &self,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Rejudged, RejudgingError>> + Send;

    /// Judges `page`, unless a newer walk stopped its own or it was judged already.
    fn judge_released(
        &self,
        page: &ReleasedJudging,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Rejudged, RejudgingError>> + Send;
}

/// The walk over the released artefacts: which page is due, and the next one asked for.
pub trait ReleasedJudgingPages: Send + Sync {
    /// Starts a walk, stopping any in progress; answers its first page.
    fn start(&self) -> impl Future<Output = Result<ReleasedJudging, RejudgingError>> + Send;

    /// `page` belongs to the walk in progress and is the next it has to judge.
    fn is_due(
        &self,
        page: &ReleasedJudging,
    ) -> impl Future<Output = Result<bool, RejudgingError>> + Send;

    /// Records `page` judged up to where `next` starts and, unless it was the last, asks for
    /// `next`; once only, however often `page` is judged.
    fn judged(
        &self,
        page: &ReleasedJudging,
        next: &ReleasedJudging,
        is_last: bool,
    ) -> impl Future<Output = Result<(), RejudgingError>> + Send;
}

/// Where the next page of judging a repository that began enforcing policy is asked for.
pub trait EnforcedRepositoryPages: Send + Sync {
    fn continue_after(
        &self,
        next: &EnforcedRepositoryJudging,
    ) -> impl Future<Output = Result<(), RejudgingError>> + Send;
}

/// Judging as the released pass asks it: an artefact against a repository's policy, now.
pub trait JudgeArtefact: Send + Sync {
    fn judge(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Verdict, JudgingError>> + Send;

    /// `judge` for each of a page of holdings, in the order asked: one that cannot be judged keeps
    /// no other from it. What judges overrides it to read the page at once.
    fn judge_among(
        &self,
        holdings: &[Holding],
        now: OffsetDateTime,
    ) -> impl Future<Output = Vec<Result<Verdict, JudgingError>>> + Send {
        one_at_a_time(self, holdings, now)
    }

    /// Whether something of a kind a rule of the policy `refusal` was judged under judges is still to
    /// be read, or was read since, so that `refusal` may yet be taken back.
    fn is_awaiting_reading(
        &self,
        _refusal: &Verdict,
        _repository: &str,
        _authority: Uuid,
        _digest: &Digest,
    ) -> impl Future<Output = Result<bool, JudgingError>> + Send {
        std::future::ready(Ok(false))
    }
}

/// Judges each of `holdings` alone.
pub(super) async fn one_at_a_time(
    judging: &(impl JudgeArtefact + ?Sized),
    holdings: &[Holding],
    now: OffsetDateTime,
) -> Vec<Result<Verdict, JudgingError>> {
    let mut judged = Vec::with_capacity(holdings.len());
    for holding in holdings {
        let verdict = judging
            .judge(
                &holding.repository,
                holding.authority,
                &holding.digest,
                holding.aged_from,
                now,
            )
            .await;
        judged.push(verdict);
    }
    judged
}

impl<J: JudgeArtefact> JudgeArtefact for std::sync::Arc<J> {
    async fn judge(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        (**self)
            .judge(repository, authority, digest, pushed_at, now)
            .await
    }

    async fn judge_among(
        &self,
        holdings: &[Holding],
        now: OffsetDateTime,
    ) -> Vec<Result<Verdict, JudgingError>> {
        (**self).judge_among(holdings, now).await
    }

    async fn is_awaiting_reading(
        &self,
        refusal: &Verdict,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
    ) -> Result<bool, JudgingError> {
        (**self)
            .is_awaiting_reading(refusal, repository, authority, digest)
            .await
    }
}

/// How far an artefact's evaluation is, read without judging it.
pub trait ArtefactEvaluation: Send + Sync {
    /// Why the artefact cannot be judged on its findings yet, or ever; none once it can be.
    fn lacking(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Option<UnevaluableReason>, JudgingError>> + Send;
}

impl<J: ArtefactEvaluation> ArtefactEvaluation for std::sync::Arc<J> {
    async fn lacking(&self, digest: &Digest) -> Result<Option<UnevaluableReason>, JudgingError> {
        (**self).lacking(digest).await
    }
}

/// Tells when an artefact's evaluation is worth reading again.
pub trait EvaluationProgress: Send + Sync {
    /// Completes at the first progress made since this was called, not since it was awaited.
    fn next(&self, digest: &Digest) -> impl Future<Output = ()> + Send + 'static;
}

/// A verdict, the findings it was judged on, and whether it is kept: only a kept refusal's denial
/// resolves at its reference.
#[derive(Debug, Clone, PartialEq)]
pub struct Judgement {
    pub verdict: Verdict,
    pub findings: Vec<JudgedFinding>,
    pub is_kept: bool,
    /// How its signatures stood when judged; none when nothing was judged of it.
    pub signature: Option<SignatureStanding>,
    /// The index whose signature it stood by, where its own did not count.
    pub signed_index: Option<String>,
    /// The signed SBOM standing in for a composition Vauban could not read, where one did.
    pub supplied: Option<SupplyStanding>,
    /// The index whose provenance it was judged on, where that was not its own.
    pub provenance_index: Option<String>,
}

/// A verdict judged now, kept nowhere, with the findings it was judged on: what a read of a
/// verdict asks.
pub trait ForeseeJudgement: Send + Sync {
    fn foresee_judgement(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Judgement, JudgingError>> + Send;
}

/// The verdict an artefact stands under now.
#[derive(Debug, Clone, PartialEq)]
pub struct StandingVerdict {
    pub verdict: Verdict,
    /// Whether it is kept: only then does the refusal it may carry have an address.
    pub is_kept: bool,
}

/// Where the verdict an artefact stands under now is read, judged there and then when none is kept.
pub trait StandingVerdicts: Send + Sync {
    /// None when none is kept and the artefact is no longer held in `repository`, is still being
    /// evaluated or cannot be judged.
    fn standing_verdict(
        &self,
        caller: &Caller,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
    ) -> impl Future<Output = Result<Option<StandingVerdict>, StandingVerdictsError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the verdict an artefact stands under cannot be told: {0}")]
pub struct StandingVerdictsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// A verdict as judging would give it now, kept nowhere: what a preview asks.
pub trait ForeseeVerdict: Send + Sync {
    fn foresee(
        &self,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Verdict, JudgingError>> + Send;
}

/// What a draft policy would decide of an artefact now, with no verdict read or kept: what a
/// preview of a draft asks.
pub trait DecideUnderDraft: Send + Sync {
    fn decide_under(
        &self,
        draft: &InheritedPolicy,
        repository: &str,
        authority: Uuid,
        digest: &Digest,
        pushed_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Decision, JudgingError>> + Send;

    /// What `draft` decides of each of `holdings`, in the order given, as `decide_under` would.
    fn decide_among(
        &self,
        draft: &InheritedPolicy,
        holdings: &[Holding],
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Vec<Decision>, JudgingError>> + Send {
        async move {
            let mut decided = Vec::with_capacity(holdings.len());
            for holding in holdings {
                decided.push(
                    self.decide_under(
                        draft,
                        &holding.repository,
                        holding.authority,
                        &holding.digest,
                        holding.aged_from,
                        now,
                    )
                    .await?,
                );
            }
            Ok(decided)
        }
    }
}

/// Previews of a draft policy across every declared repository, started and read by `caller`.
pub trait PreviewDraft: Send + Sync {
    /// Starts previewing `draft` as asked `at`, superseding the preview still being judged; its
    /// pages are judged later.
    fn start(
        &self,
        caller: &Caller,
        draft: &str,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<DraftImpact, DraftPreviewError>> + Send;

    /// The preview `id` as judged so far; none for a preview never started.
    fn read(
        &self,
        caller: &Caller,
        id: Uuid,
    ) -> impl Future<Output = Result<Option<DraftImpact>, DraftPreviewError>> + Send;
}

/// Judges the next page of a draft's preview.
pub trait JudgePreviewPage: Send + Sync {
    fn judge(
        &self,
        page: &PolicyPreviewPage,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<(), PreviewUnavailable>> + Send;
}

/// Where previews of draft policies are kept while their pages are judged.
pub trait PolicyPreviews: Send + Sync {
    /// Keeps `preview`, supersedes any other still being judged, and asks for its first page.
    fn start(
        &self,
        preview: &PreviewProgress,
    ) -> impl Future<Output = Result<(), PreviewUnavailable>> + Send;

    fn find(
        &self,
        id: Uuid,
    ) -> impl Future<Output = Result<Option<PreviewProgress>, PreviewUnavailable>> + Send;

    /// Drops every preview started before `moment`, judged or not.
    fn forget_started_before(
        &self,
        moment: OffsetDateTime,
    ) -> impl Future<Output = Result<(), PreviewUnavailable>> + Send;

    /// Keeps `judged`, a page counted after `from`, unless the preview no longer stands at `from`
    /// or was superseded; asks for its next page unless it is complete.
    fn record(
        &self,
        from: Option<&HoldingCursor>,
        judged: &PreviewProgress,
    ) -> impl Future<Output = Result<(), PreviewUnavailable>> + Send;
}

/// What re-evaluation remembers: the verdicts before a set, and the released artefacts that
/// became non-compliant under it.
pub trait Reevaluations: Send + Sync {
    /// For each of `keys`, whether the latest verdict on its artefact in its repository under a set
    /// before its own refused it; none when no earlier verdict is kept.
    fn were_non_compliant_before(
        &self,
        keys: &[VerdictKey],
    ) -> impl Future<Output = Result<Vec<Option<bool>>, ReevaluationsError>> + Send;

    /// Keeping one already kept changes nothing.
    fn became_non_compliant(
        &self,
        became: &[BecameNonCompliant],
    ) -> impl Future<Output = Result<(), ReevaluationsError>> + Send;

    fn became_under(
        &self,
        advisory_set: i64,
    ) -> impl Future<Output = Result<Vec<BecameNonCompliant>, ReevaluationsError>> + Send;
}

/// A released artefact refused under `advisory_set` that an earlier verdict did not refuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BecameNonCompliant {
    pub advisory_set: i64,
    pub repository: String,
    pub artefact_digest: String,
    /// The repository whose read rule decides who may see it.
    pub authority: Uuid,
    pub denial: DenialRef,
}

#[derive(Debug, thiserror::Error)]
#[error("re-evaluation's record is unavailable: {0}")]
pub struct ReevaluationsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Whether a caller may read a repository's waivers, or waive in it, on its authority.
pub trait WaiverAccess: Send + Sync {
    fn may_read(
        &self,
        caller: &Caller,
        authority: Uuid,
    ) -> impl Future<Output = Result<bool, WaiverAccessError>> + Send;

    fn may_waive(
        &self,
        caller: &Caller,
        authority: Uuid,
    ) -> impl Future<Output = Result<bool, WaiverAccessError>> + Send;

    /// The authorities the caller may waive under, in one read: what to offer, never what to
    /// decide on.
    fn waivable(
        &self,
        caller: &Caller,
    ) -> impl Future<Output = Result<Vec<Uuid>, WaiverAccessError>> + Send;

    /// Those of `authorities` where `may_read` would answer yes, decided together.
    fn readable_among(
        &self,
        caller: &Caller,
        authorities: &[Uuid],
    ) -> impl Future<Output = Result<HashSet<Uuid>, WaiverAccessError>> + Send;

    /// Those of `authorities` where `may_waive` would answer yes, decided together.
    fn waivable_among(
        &self,
        caller: &Caller,
        authorities: &[Uuid],
    ) -> impl Future<Output = Result<HashSet<Uuid>, WaiverAccessError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("who may read or waive cannot be decided: {0}")]
pub struct WaiverAccessError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// The registry's declared repositories, by authority and name: what a waiver is granted in.
pub trait RepositoryNames: Send + Sync {
    fn declared(
        &self,
    ) -> impl Future<Output = Result<Vec<(Uuid, String)>, RepositoryNamesError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the repositories' names are unavailable: {0}")]
pub struct RepositoryNamesError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Where each replica writes how many pulls met one same end, by the hour.
pub trait HourlyPullLog: Send + Sync {
    /// Each hour's count as this replica holds it now: writing an hour again replaces it.
    fn keep(
        &self,
        replica: Uuid,
        hours: &[(OffsetDateTime, u64)],
    ) -> impl Future<Output = Result<(), HourlyPullLogError>> + Send;

    /// Drops every hour that began before `moment`, whichever replica wrote it.
    fn forget_before(
        &self,
        moment: OffsetDateTime,
    ) -> impl Future<Output = Result<(), HourlyPullLogError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the hourly counts of pulls cannot be written: {0}")]
pub struct HourlyPullLogError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// How a pulled manifest stands as signatures or attestations, recognised by what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attachment {
    /// It holds only such documents, about this image, which the same repository holds.
    BesideItsSubject(Digest),
    /// What it holds has not been read yet.
    NotReadYet,
    NotBesideItsSubject,
}

/// What each pulled manifest is, as an attachment to an image.
pub trait Attachments: Send + Sync {
    fn standing(
        &self,
        repository: &str,
        manifest: &Digest,
    ) -> impl Future<Output = Result<Attachment, AttachmentsUnavailable>> + Send;
}

/// Which of many held artefacts are attached to an image, and so count nowhere on their own.
pub trait HeldAttachments: Send + Sync {
    /// Whether each of `held`, a repository's name and a digest, is one, in the order asked.
    fn are_attached(
        &self,
        held: &[(&str, &Digest)],
    ) -> impl Future<Output = Result<Vec<bool>, AttachmentsUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the attachments cannot be read: {0}")]
pub struct AttachmentsUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// The verdicts kept, of which those that can no longer be current go.
pub trait SupersededVerdicts: Send + Sync {
    /// Among the `count` verdicts that follow `after` in the order of their keys, removes each
    /// superseded before `superseded_before`: a verdict kept since on the same artefact, in the
    /// same repository, is as new on every input and newer on one. The latest one under an
    /// artefact's last advisory set stays, and the latest from before that set.
    fn remove_among(
        &self,
        after: Option<&VerdictKey>,
        count: i64,
        superseded_before: OffsetDateTime,
    ) -> impl Future<Output = Result<VerdictsRemoved, SupersededVerdictsError>> + Send;
}

/// How many of a page's verdicts went, and the last one read; none past the last page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictsRemoved {
    pub removed: u64,
    pub last: Option<VerdictKey>,
}

#[derive(Debug, thiserror::Error)]
#[error("the superseded verdicts cannot be removed: {0}")]
pub struct SupersededVerdictsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);
