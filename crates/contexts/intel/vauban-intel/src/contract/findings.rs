use std::collections::HashMap;
use std::future::Future;

/// A finding as other contexts read it: which advisory affects which component, where, how badly
/// the feed says, and what fixes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedFinding {
    pub advisory: String,
    pub feed: String,
    pub component: String,
    pub path: String,
    /// As the feed states it (`HIGH`, `MODERATE`), never inferred.
    pub severity: Option<String>,
    pub scoring: Scoring,
    pub fixed_version: Option<String>,
    /// False where the component's version or the advisory's bounds could not be ordered: the
    /// advisory may affect it.
    pub is_version_compared: bool,
    /// Whether its advisory reports no vulnerability, only that a package is no longer maintained or
    /// a notice about it.
    pub is_informational: bool,
}

/// What an advisory's CVSS vectors were read to state, and its findings carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scoring {
    /// Kept by a release that did not read scores, until `maintain` reads it.
    NotScoredYet,
    /// The highest base score of the vectors it states.
    Stated(BaseScore),
    NoneStated,
}

impl Scoring {
    /// As read from a record: what it states, or none.
    pub fn read(score: Option<BaseScore>) -> Self {
        score.map_or(Self::NoneStated, Self::Stated)
    }

    pub fn stated(self) -> Option<BaseScore> {
        match self {
            Self::Stated(score) => Some(score),
            Self::NotScoredYet | Self::NoneStated => None,
        }
    }

    /// Whether a score is stated; `None` until it is read.
    pub fn is_stated(self) -> Option<bool> {
        match self {
            Self::Stated(_) => Some(true),
            Self::NoneStated => Some(false),
            Self::NotScoredYet => None,
        }
    }
}

/// A CVSS base score, from 0.0 to 10.0, kept in the tenths every CVSS version rounds it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseScore(u8);

impl BaseScore {
    pub const HIGHEST: Self = Self(100);

    /// `None` outside 0.0 to 10.0.
    pub fn new(value: f64) -> Option<Self> {
        (0.0..=10.0)
            .contains(&value)
            .then(|| Self((value * 10.0).round() as u8))
    }

    pub fn value(self) -> f64 {
        f64::from(self.0) / 10.0
    }
}

impl std::fmt::Display for BaseScore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:.1}", self.value())
    }
}

/// The findings matching keeps for an artefact, by manifest digest.
pub trait ArtefactFindings: Send + Sync {
    fn of(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<Vec<PublishedFinding>, FindingsUnavailable>> + Send;

    /// The findings of each of a page of digests, each in `of`'s order; a digest absent from
    /// the answer has none.
    fn of_among(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable>> + Send;

    /// How far matching the artefact's recorded composition is: until it is settled, `of` may not
    /// answer all its findings. Asked before `of`, no matching in between is missed.
    fn matching_of(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<Matching, FindingsUnavailable>> + Send;

    /// `matching_of` each of a page of digests.
    fn matching_among(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<HashMap<String, Matching>, FindingsUnavailable>> + Send;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Matching {
    Settled,
    Awaited,
    /// It failed for good: nothing matches the artefact until an operator acts.
    GivenUp,
}

#[derive(Debug, thiserror::Error)]
#[error("the findings are unavailable: {0}")]
pub struct FindingsUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// How many advisories are found in at least one artefact: the Findings screen's rows.
pub trait FindingsCount: Send + Sync {
    fn advisories_found(&self) -> impl Future<Output = Result<u64, FindingsUnavailable>> + Send;

    /// Of those that reach a holding, the ones none had reached before `advisory_set`.
    fn advisories_first_found_in(
        &self,
        advisory_set: i64,
    ) -> impl Future<Output = Result<u64, FindingsUnavailable>> + Send;
}
