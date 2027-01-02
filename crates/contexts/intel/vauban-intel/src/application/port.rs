use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::future::Future;

use time::OffsetDateTime;
use vauban_identity_contract::Caller;

use crate::contract::{
    BaseScore, ExposureRebuildRequested, FindingsUnavailable, PackageAdvisoriesUnavailable,
    RepositoryExposurePage, Scoring,
};
use vauban_registry::contract::ArtefactHoldings;
use vauban_storage::contract::Digest;

use crate::domain::{Advisory, AdvisoryRange, Finding, Listing};

/// What a feed lists, as kept: a complete sync names every advisory the feed still lists.
pub trait FeedListings: Send + Sync {
    /// How many advisories `feed` listed when last read whole, still matched.
    fn listed(&self, feed: &str) -> impl Future<Output = Result<u64, AdvisorySetsError>> + Send;

    /// The ids of those `listing`, all the feed lists now, no longer names.
    fn unlisted(
        &self,
        feed: &str,
        listing: &Listing,
    ) -> impl Future<Output = Result<Vec<String>, AdvisorySetsError>> + Send;

    /// Records in `set` that `feed` no longer lists `advisories`: they are matched by no range
    /// until it lists them again.
    fn no_longer_listed(
        &self,
        set: i64,
        feed: &str,
        advisories: &[String],
    ) -> impl Future<Output = Result<(), AdvisorySetsError>> + Send;
}

/// Where advisories are kept, one advisory set after another: each sync commits one.
pub trait AdvisorySets: Send + Sync {
    /// The last committed advisory set: 0 before the first.
    fn current(&self) -> impl Future<Output = Result<i64, AdvisorySetsError>> + Send;

    /// The set a sync writes into: the one an interrupted sync left open, or the next.
    fn open(&self) -> impl Future<Output = Result<i64, AdvisorySetsError>> + Send;

    /// Keeps the advisories `feed` modified since it last asserted them.
    fn record(
        &self,
        set: i64,
        feed: &str,
        advisories: &[Advisory],
    ) -> impl Future<Output = Result<(), AdvisorySetsError>> + Send;

    /// Commits `set` if it changed anything; the advisory set now current.
    fn commit(&self, set: i64) -> impl Future<Output = Result<i64, AdvisorySetsError>> + Send;

    /// Has `feeds` alone synced from now on: the advisories of any other are kept, but count neither in
    /// how old the advisories are nor in what is compared, until it is synced again.
    fn sync_only(
        &self,
        feeds: &[String],
    ) -> impl Future<Output = Result<(), AdvisorySetsError>> + Send;

    /// Keeps that the advisories of `feed` are from `at`.
    fn refreshed(
        &self,
        feed: &str,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), AdvisorySetsError>> + Send;

    fn last_refreshed(
        &self,
        feed: &str,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, AdvisorySetsError>> + Send;

    /// When the advisories of the oldest feed synced are from: none where none is.
    fn least_recent_refresh(
        &self,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, AdvisorySetsError>> + Send;
    /// Every feed synced, by name, with when its advisories are from.
    fn refreshes(&self)
    -> impl Future<Output = Result<Vec<FeedRefresh>, AdvisorySetsError>> + Send;
    /// When the current advisory set was committed: none before the first.
    fn current_committed_at(
        &self,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, AdvisorySetsError>> + Send;
}

/// A feed, and when its advisories are from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedRefresh {
    pub feed: String,
    pub last_refreshed_at: OffsetDateTime,
}

#[derive(Debug, thiserror::Error)]
pub enum AdvisorySetsError {
    #[error("the advisories are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Records in a feed's own words, a batch at a time.
pub type Batches<'a> = Box<dyn Iterator<Item = Result<Vec<Vec<u8>>, FeedError>> + Send + 'a>;

/// Where a feed's records are read from: a mirror bundle, or the feed itself.
pub trait FeedSource: Send + Sync {
    /// Every record `feed` publishes.
    fn records(&self, feed: &str) -> Result<Batches<'_>, FeedError>;
}

#[derive(Debug, thiserror::Error)]
pub enum FeedError {
    #[error("feed `{feed}` is unreadable: {reason}")]
    Unreadable { feed: String, reason: String },
}

/// A range as it is kept: with the advisory and feed that assert it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiledRange {
    pub feed: String,
    pub advisory_id: String,
    pub severity: Option<String>,
    pub scoring: Scoring,
    pub range: AdvisoryRange,
}

/// One range of an advisory, with what an audit shows of the advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiledAdvisory {
    pub feed: String,
    pub id: String,
    pub summary: Option<String>,
    pub severity: Option<String>,
    /// The record's advisory reference, else its first reference.
    pub url: Option<String>,
    pub range: AdvisoryRange,
}

/// The ranges filed against packages, each advisory's together, an audit's index.
pub trait FiledAdvisories: Send + Sync {
    fn filed_against(
        &self,
        ecosystem: &str,
        packages: &[String],
    ) -> impl Future<Output = Result<Vec<FiledAdvisory>, PackageAdvisoriesUnavailable>> + Send;
}

/// Candidate selection's index: the ranges filed under one package's key.
pub trait RangesByKey: Send + Sync {
    fn filed_under(
        &self,
        ecosystem: &str,
        package: &str,
    ) -> impl Future<Output = Result<Vec<FiledRange>, MatchingError>> + Send;
}

/// Which ecosystems the install holds advisories for.
pub trait EcosystemsHeld: Send + Sync {
    /// Those of `ecosystems`, named as OSV files them, at least one advisory is filed under.
    fn held_among(
        &self,
        ecosystems: &[String],
    ) -> impl Future<Output = Result<Vec<String>, FindingsUnavailable>> + Send;
}

/// The ranges filed under advisory keys, read with the version of the set in force in one snapshot.
pub trait RangesInForce: Send + Sync {
    fn filed_in_force(
        &self,
        keys: &[PackageKey],
    ) -> impl Future<Output = Result<RangesOfSet, MatchingError>> + Send;
}

/// The ranges filed under the keys asked, and the advisory set they are those of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangesOfSet {
    pub advisory_set: i64,
    pub ranges: Vec<RangeInForce>,
}

/// A filed range, with what its advisory's record says beside whom it affects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeInForce {
    pub filed: FiledRange,
    pub aliases: Vec<String>,
    pub is_informational: bool,
}

impl Borrow<FiledRange> for RangeInForce {
    fn borrow(&self) -> &FiledRange {
        &self.filed
    }
}

/// The committed advisory sets whose delta is still to be matched.
pub trait AdvisorySetDeltas: Send + Sync {
    /// Committed sets never matched, or changed since they were, oldest first.
    fn unmatched(&self) -> impl Future<Output = Result<Vec<i64>, MatchingError>> + Send;

    /// How many advisories `set` added or changed.
    fn changed_count(&self, set: i64) -> impl Future<Output = Result<u64, MatchingError>> + Send;

    /// At most `limit` of the advisories `set` added or changed, the first ones after `after` by
    /// feed and id, with every range they now assert.
    fn changed_in(
        &self,
        set: i64,
        after: Option<&AdvisoryReference>,
        limit: usize,
    ) -> impl Future<Output = Result<ChangedAdvisories, MatchingError>> + Send;

    /// Marks `set` matched as of when its changes were read: a later change matches it again.
    fn rematched(
        &self,
        set: i64,
        as_of: OffsetDateTime,
    ) -> impl Future<Output = Result<(), MatchingError>> + Send;
}

/// An advisory by the feed that publishes it and its id there.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AdvisoryReference {
    pub feed: String,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedAdvisories {
    pub advisories: Vec<AdvisoryReference>,
    pub ranges: Vec<FiledRange>,
    /// When they were read.
    pub as_of: OffsetDateTime,
}

/// The finding projection, replaced an advisory set's changed advisories at a time.
pub trait FindingsByAdvisory: Send + Sync {
    /// Replaces every finding of `advisories` with `findings`, and answers the artefacts whose
    /// findings changed.
    fn replace_advisories(
        &self,
        advisories: &[AdvisoryReference],
        findings: &[Finding],
    ) -> impl Future<Output = Result<Vec<String>, MatchingError>> + Send;

    /// Replaces every finding of `advisories` with one per occurrence of each `affected` component
    /// version, all at once, and answers the artefacts whose findings changed.
    fn replace_affected(
        &self,
        advisories: &[AdvisoryReference],
        affected: &[AffectedVersion],
    ) -> impl Future<Output = Result<Vec<String>, MatchingError>> + Send;
}

/// What advisories file their ranges under: an ecosystem and a package in it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackageKey {
    pub ecosystem: String,
    pub package: String,
}

/// Every range kept, read a few whole packages at a time.
pub trait RangesInOrder: Send + Sync {
    /// The ranges filed under the `packages` keys that follow `after`, in key order.
    fn following(
        &self,
        after: Option<&PackageKey>,
        packages: i64,
    ) -> impl Future<Output = Result<Vec<FiledRange>, MatchingError>> + Send;
}

/// Rebuilds of the finding projection: requested, written beside the projection in use, then
/// swapped in.
pub trait FindingsRebuilds: Send + Sync {
    /// The latest rebuild requested and not yet answered.
    fn requested(&self) -> impl Future<Output = Result<Option<i64>, MatchingError>> + Send;

    /// Leaves no projection but the one in use, whatever an unfinished rebuild wrote.
    fn abandon(&self) -> impl Future<Output = Result<(), MatchingError>> + Send;

    /// Starts an empty projection beside the one in use.
    fn begin(&self) -> impl Future<Output = Result<(), MatchingError>> + Send;

    /// Keeps a finding in every artefact where each of `affected` occurs; answers how many.
    fn keep(
        &self,
        affected: &[AffectedVersion],
    ) -> impl Future<Output = Result<usize, MatchingError>> + Send;

    /// Puts the new projection in use, answering every request up to `request`.
    fn swap(&self, request: i64) -> impl Future<Output = Result<(), MatchingError>> + Send;
}

/// An advisory not scored yet, with the record it was kept from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnscoredAdvisory {
    pub advisory: AdvisoryReference,
    pub document: Vec<u8>,
}

/// The scoring of the advisories kept before they were scored: requested, then answered.
pub trait AdvisoryScoring: Send + Sync {
    /// The latest scoring requested and not yet answered.
    fn requested(&self) -> impl Future<Output = Result<Option<i64>, MatchingError>> + Send;

    /// Those not scored yet after `after`, in key order.
    fn unscored_following(
        &self,
        after: Option<&AdvisoryReference>,
        advisories: i64,
    ) -> impl Future<Output = Result<Vec<UnscoredAdvisory>, MatchingError>> + Send;

    /// Keeps what each advisory not scored yet states, if anything, asking for the findings to be
    /// rebuilt when what any of them carries changes; answers how many are scored.
    fn keep(
        &self,
        scores: &[(AdvisoryReference, Option<BaseScore>)],
    ) -> impl Future<Output = Result<usize, MatchingError>> + Send;

    /// Answers every request up to `request`.
    fn answer(&self, request: i64) -> impl Future<Output = Result<(), MatchingError>> + Send;
}

/// The room a rebuild of the finding projection has beside the one in use.
pub trait RoomToRebuild: Send + Sync {
    /// Refuses a rebuild that would fill the disk with [`MatchingError::NoRoomToRebuild`].
    fn check(&self) -> impl Future<Output = Result<(), MatchingError>> + Send;
}

/// A component version an advisory's range affects, by the handle composition gave it for this
/// read: a finding wherever it occurs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AffectedVersion {
    pub component: i64,
    pub feed: String,
    pub advisory_id: String,
    pub severity: Option<String>,
    pub scoring: Scoring,
    pub fixed_version: Option<String>,
    pub is_version_compared: bool,
}

/// Turns at the finding projection: matching at ingest takes one beside any other, a delta takes
/// one alone, so neither replaces findings the other read before they changed.
pub trait MatchingTurns: Send + Sync {
    /// Held until dropped.
    type Turn: Send;

    fn shared(&self) -> impl Future<Output = Result<Self::Turn, MatchingError>> + Send;

    fn exclusive(&self) -> impl Future<Output = Result<Self::Turn, MatchingError>> + Send;
}

/// The finding projection, kept per artefact.
pub trait Findings: Send + Sync {
    /// Replaces every finding of the artefact, matched against its facts at `facts_version`:
    /// matching it again changes nothing.
    fn replace(
        &self,
        digest: &str,
        facts_version: i64,
        findings: &[Finding],
    ) -> impl Future<Output = Result<(), MatchingError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum MatchingError {
    #[error(transparent)]
    Composition(#[from] vauban_composition::contract::ReadModelError),
    #[error("the advisories or findings are unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("the findings are not rebuilt: {0}")]
    NoRoomToRebuild(String),
}

/// Matching's in-port: an artefact's findings brought up to its composition.
pub trait MatchArtefact: Send + Sync {
    /// Matches the artefact's composition as recorded at `facts_version`.
    fn match_artefact(
        &self,
        digest: &str,
        facts_version: i64,
    ) -> impl Future<Output = Result<(), MatchingError>> + Send;
}

impl<M: MatchArtefact> MatchArtefact for &M {
    fn match_artefact(
        &self,
        digest: &str,
        facts_version: i64,
    ) -> impl Future<Output = Result<(), MatchingError>> + Send {
        (**self).match_artefact(digest, facts_version)
    }
}

/// What each advisory reaches, kept an artefact at a time.
pub trait Exposures: Send + Sync {
    /// Counts the artefact's holdings, by authority, toward the advisories found in it now, in
    /// place of what it counted before, both read once no other refresh of it is under way:
    /// refreshing it again changes nothing.
    fn refresh(
        &self,
        digest: &Digest,
        holdings: &impl ArtefactHoldings,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send;

    /// Counts again what every advisory reaches from what each artefact last counted toward it,
    /// in place of what was kept: what a rebuild ends on, and what repairs any drift.
    fn recount(&self) -> impl Future<Output = Result<(), ExposureError>> + Send;

    /// Counts everything again when a release that kept no severity or fix has changed what is
    /// counted since, and says whether it did: of any number asking at once, one does.
    fn recount_drifted(&self) -> impl Future<Output = Result<bool, ExposureError>> + Send;
}

impl<E: Exposures> Exposures for &E {
    fn refresh(
        &self,
        digest: &Digest,
        holdings: &impl ArtefactHoldings,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send {
        (**self).refresh(digest, holdings)
    }

    fn recount(&self) -> impl Future<Output = Result<(), ExposureError>> + Send {
        (**self).recount()
    }

    fn recount_drifted(&self) -> impl Future<Output = Result<bool, ExposureError>> + Send {
        (**self).recount_drifted()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ExposureError {
    #[error("not an artefact digest: {0}")]
    NotADigest(#[from] vauban_storage::contract::DigestError),
    #[error(transparent)]
    Holdings(#[from] vauban_registry::contract::HoldingsError),
    #[error("what advisories reach is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Exposure's in-port: what an artefact counts toward brought up to its findings and holdings.
pub trait RefreshExposure: Send + Sync {
    fn refresh_exposure(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send;
}

impl<R: RefreshExposure> RefreshExposure for &R {
    fn refresh_exposure(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send {
        (**self).refresh_exposure(digest)
    }
}

/// Exposure's in-port for many artefacts at once, a page at a time.
pub trait RefreshExposurePages: Send + Sync {
    /// Refreshes a page of what the repository holds, and asks for the next if there may be one.
    fn refresh_repository(
        &self,
        page: &RepositoryExposurePage,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send;

    /// Refreshes a page of every held artefact, and asks for the next if there may be one.
    fn rebuild(
        &self,
        page: &ExposureRebuildRequested,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send;
}

impl<P: RefreshExposurePages> RefreshExposurePages for &P {
    fn refresh_repository(
        &self,
        page: &RepositoryExposurePage,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send {
        (**self).refresh_repository(page)
    }

    fn rebuild(
        &self,
        page: &ExposureRebuildRequested,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send {
        (**self).rebuild(page)
    }
}

/// Where the next page of refreshing is asked for.
pub trait ExposurePageQueue: Send + Sync {
    fn continue_repository(
        &self,
        next: &RepositoryExposurePage,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send;

    fn continue_rebuild(
        &self,
        next: &ExposureRebuildRequested,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send;
}

impl<Q: ExposurePageQueue> ExposurePageQueue for &Q {
    fn continue_repository(
        &self,
        next: &RepositoryExposurePage,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send {
        (**self).continue_repository(next)
    }

    fn continue_rebuild(
        &self,
        next: &ExposureRebuildRequested,
    ) -> impl Future<Output = Result<(), ExposureError>> + Send {
        (**self).continue_rebuild(next)
    }
}

/// Who may read which feeds the install syncs: whoever administers the install.
pub trait FeedsAccess: Send + Sync {
    fn may_read(
        &self,
        caller: &Caller,
    ) -> impl Future<Output = Result<bool, FeedsAccessError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum FeedsAccessError {
    #[error("who may read the feeds cannot be decided: {0}")]
    Undecidable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Who may read the findings register: whoever administers the install.
pub trait FindingsAccess: Send + Sync {
    fn may_read(
        &self,
        caller: &Caller,
    ) -> impl Future<Output = Result<bool, FeedsAccessError>> + Send;
}

/// The advisories an id names: its own record in each feed, and every record that aliases it or
/// comes from it, as a distribution's does.
pub trait AdvisoryResolution: Send + Sync {
    fn resolve(
        &self,
        id: &str,
    ) -> impl Future<Output = Result<Vec<ResolvedAdvisory>, FindingsUnavailable>> + Send;
}

/// The feeds no longer synced, whose advisories are kept and go on being found.
pub trait FeedsNoLongerSynced: Send + Sync {
    fn no_longer_synced(
        &self,
    ) -> impl Future<Output = Result<HashSet<String>, FindingsUnavailable>> + Send;
}

/// The CVE each of some advisories is about.
pub trait CveOfAdvisories: Send + Sync {
    /// The one CVE each names, as an alias or as where it comes from; an advisory that names
    /// several, none, or is that CVE's own record is left out.
    fn cve_of(
        &self,
        advisories: &[AdvisoryReference],
    ) -> impl Future<Output = Result<HashMap<AdvisoryReference, String>, FindingsUnavailable>> + Send;
}

/// A record an id names, and whether its feed withdrew it or no longer lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAdvisory {
    pub advisory: AdvisoryReference,
    pub is_withdrawn: bool,
    pub is_no_longer_listed: bool,
}

/// Who is answered what an advisory affects across the whole install: whoever administers it.
pub trait AffectedAccess: Send + Sync {
    fn may_ask(
        &self,
        caller: &Caller,
    ) -> impl Future<Output = Result<bool, FeedsAccessError>> + Send;
}

/// The findings register: each advisory found in at least one artefact, the most widespread first.
pub trait FindingsRegister: Send + Sync {
    /// Up to `limit` advisories reaching a holding in `scope` and passing `filter` after `after`,
    /// by released holdings reached, most first, then by holdings reached, most first, then by feed
    /// and advisory.
    fn page(
        &self,
        scope: &RegisterScope,
        filter: &RegisterFilter,
        after: Option<&RegisterCursor>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<FoundAdvisory>, FindingsUnavailable>> + Send;

    /// Each severity a feed states of an advisory reaching a holding in `scope`, by name.
    fn severities(
        &self,
        scope: &RegisterScope,
    ) -> impl Future<Output = Result<Vec<String>, FindingsUnavailable>> + Send;

    /// What the register of `scope` passing `filter` counts, across every page.
    fn total(
        &self,
        scope: &RegisterScope,
        filter: &RegisterFilter,
    ) -> impl Future<Output = Result<RegisterTotal, FindingsUnavailable>> + Send;

    /// Each component of each artefact the advisory affects.
    fn affected(
        &self,
        feed: &str,
        advisory: &str,
    ) -> impl Future<Output = Result<Vec<AffectedComponent>, FindingsUnavailable>> + Send;
}

/// Whose holdings a page of the register counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterScope {
    /// Every holding of the install.
    Install,
    /// The holdings under these declared repositories, by authority.
    Authorities(Vec<uuid::Uuid>),
}

/// Which advisories of the register are read; the default reads every one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegisterFilter {
    /// Only the advisories a feed states this severity of.
    pub severity: Option<String>,
    /// Only the advisories a fix is published for, or only those none is published for.
    pub is_fix_available: Option<bool>,
    /// Only the advisories reaching a released holding.
    pub is_released_only: bool,
}

/// Across every page of the filtered register.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegisterTotal {
    pub advisories: u64,
    /// The holdings any of its advisories reaches, each once; only the released when the filter
    /// reads only the advisories reaching one.
    pub holdings: u64,
}

/// An advisory reaching at least one holding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundAdvisory {
    pub feed: String,
    pub advisory: String,
    /// As the feed states it; none when it states none.
    pub severity: Option<String>,
    /// A fix is published for a component of an artefact in scope.
    pub is_fix_available: bool,
    /// The holdings of an artefact it is found in.
    pub affected: u64,
    /// Of those, the holdings in a repository declared immutable.
    pub released: u64,
    /// The advisory set in force when it first reached a holding in scope; none when that was
    /// before it was kept.
    pub first_found_in: Option<i64>,
    pub scoring: Scoring,
}

/// Where a reading of the register left off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterCursor {
    pub released: u64,
    pub affected: u64,
    pub feed: String,
    pub advisory: String,
}

impl From<&FoundAdvisory> for RegisterCursor {
    fn from(found: &FoundAdvisory) -> Self {
        Self {
            released: found.released,
            affected: found.affected,
            feed: found.feed.clone(),
            advisory: found.advisory.clone(),
        }
    }
}

/// Every advisory kept, found in an artefact or not: what the feeds have published so far.
pub trait KnownAdvisories: Send + Sync {
    /// Up to `limit` advisories passing `filter` after `after`, the last its feed modified first,
    /// each with the holdings in `scope` it reaches.
    fn page(
        &self,
        scope: &RegisterScope,
        filter: &KnownFilter,
        after: Option<&KnownCursor>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<KnownAdvisory>, FindingsUnavailable>> + Send;

    /// How many advisories pass `filter`, across every page.
    fn total(
        &self,
        filter: &KnownFilter,
    ) -> impl Future<Output = Result<u64, FindingsUnavailable>> + Send;

    /// Each feed an advisory is kept from, by name.
    fn feeds(&self) -> impl Future<Output = Result<Vec<String>, FindingsUnavailable>> + Send;
}

/// Which of the advisories kept are read; the default reads every one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownFilter {
    /// Only those this names in full: their id, one they alias or come from, or a package they
    /// affect.
    pub named: Option<String>,
    /// Only those this feed publishes.
    pub feed: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownAdvisory {
    pub advisory: AdvisoryReference,
    /// The one CVE it aliases or comes from; none when it names several or none.
    pub cve: Option<String>,
    /// Its summary, else how its details start.
    pub summary: Option<String>,
    /// As the feed states it; none when it states none.
    pub severity: Option<String>,
    pub scoring: Scoring,
    /// When its feed last modified it.
    pub modified: OffsetDateTime,
    pub is_withdrawn: bool,
    pub is_no_longer_listed: bool,
    /// The holdings in scope of an artefact it is found in.
    pub affected: u64,
}

/// Where a reading of the advisories kept left off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownCursor {
    pub modified: OffsetDateTime,
    pub advisory: AdvisoryReference,
}

impl From<&KnownAdvisory> for KnownCursor {
    fn from(known: &KnownAdvisory) -> Self {
        Self {
            modified: known.modified,
            advisory: known.advisory.clone(),
        }
    }
}

/// A component an advisory affects in one artefact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedComponent {
    pub digest: String,
    pub component: String,
}

/// The artefacts any of a set of advisories is found in.
pub trait AffectedArtefacts: Send + Sync {
    /// Each one once.
    fn affected(
        &self,
        advisories: &[AdvisoryReference],
    ) -> impl Future<Output = Result<Vec<ArtefactFound>, FindingsUnavailable>> + Send;
}

/// An artefact, by digest, and those of the advisories asked about that are found in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtefactFound {
    pub digest: String,
    pub advisories: Vec<AdvisoryReference>,
}
