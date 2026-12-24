//! The answer to what an advisory affects: three groups, the affected and the undetermined listed
//! a page at a time, released first.

use std::collections::{BTreeMap, HashMap, HashSet};

use vauban_composition::contract::{CompositionQuality, UnknownReason};
use vauban_registry::contract::Placement;

use crate::application::port::{AdvisoryReference, ResolvedAdvisory};

const PAGE: usize = 50;
/// How many records are listed when fewer are found: a distribution writes one for each package.
const RECORDS: usize = 10;

/// How the held artefacts stand against an advisory: each counted in one group at most.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedAnswer {
    /// The records the id names, in each feed that knows it: every one found in what is held, and
    /// others up to [`RECORDS`].
    pub advisories: Vec<ResolvedAdvisory>,
    /// How many more it names, none found in what is held.
    pub more_advisories: u64,
    pub affected: AffectedGroup,
    pub undetermined: UndeterminedGroup,
    pub unaffected: u64,
    /// How many of the undetermined were judged on the SBOM their publisher signed, which is not
    /// searched here.
    pub judged_on_supplied: u64,
    /// Where each artefact listed is held, by digest, as far as the caller may read.
    pub placements: HashMap<String, Vec<Placement>>,
}

/// The held artefacts any of the records is found in: how many, and a page of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedGroup {
    pub count: u64,
    pub artefacts: Vec<AffectedArtefact>,
    /// The last one listed, when more follow it.
    pub next: Option<PageCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedArtefact {
    pub digest: String,
    /// Held by a repository declared `immutable`.
    pub is_released: bool,
    /// The records found in it.
    pub advisories: Vec<AdvisoryReference>,
}

/// The held artefacts not found affected and not of a complete composition: not known to be
/// unaffected. Those not yet analysed are counted among the causes, never listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndeterminedGroup {
    pub count: u64,
    /// How many are undetermined for each cause, adding up to `count`.
    pub causes: Vec<CauseCount>,
    pub artefacts: Vec<UndeterminedArtefact>,
    pub next: Option<PageCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndeterminedArtefact {
    pub digest: String,
    pub is_released: bool,
    pub cause: UndeterminedCause,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UndeterminedCause {
    NotAnalysed,
    PartialComposition,
    NoPackageDatabase,
    UnreadableDatabase,
    UnsupportedDatabase,
    LimitCrossed,
    EscapesRoot,
    UnreadableLayer,
    UnreadableManifest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CauseCount {
    pub cause: UndeterminedCause,
    pub count: u64,
}

/// Where a page ends: released first, then by digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageCursor {
    pub is_released: bool,
    pub digest: String,
}

/// The page each list is read from: the first, unless a cursor names where the last one ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pages {
    pub affected_after: Option<PageCursor>,
    pub undetermined_after: Option<PageCursor>,
}

impl PageCursor {
    fn position(&self) -> (bool, &str) {
        (!self.is_released, &self.digest)
    }
}

/// An artefact some list holds, placed by where it stands in it.
pub(super) trait Listed: Clone {
    fn cursor(&self) -> PageCursor;
}

impl Listed for AffectedArtefact {
    fn cursor(&self) -> PageCursor {
        PageCursor {
            is_released: self.is_released,
            digest: self.digest.clone(),
        }
    }
}

impl Listed for UndeterminedArtefact {
    fn cursor(&self) -> PageCursor {
        PageCursor {
            is_released: self.is_released,
            digest: self.digest.clone(),
        }
    }
}

/// The `resolved` records found in one of `affected`, then others up to [`RECORDS`], and how many
/// more there are.
pub(super) fn records_listed(
    resolved: Vec<ResolvedAdvisory>,
    affected: &[AffectedArtefact],
) -> (Vec<ResolvedAdvisory>, u64) {
    let found: HashSet<&AdvisoryReference> = affected
        .iter()
        .flat_map(|artefact| &artefact.advisories)
        .collect();
    let (mut listed, others): (Vec<_>, Vec<_>) = resolved
        .into_iter()
        .partition(|record| found.contains(&record.advisory));
    let room = RECORDS.saturating_sub(listed.len()).min(others.len());
    let more = (others.len() - room) as u64;
    listed.extend(others.into_iter().take(room));
    (listed, more)
}

/// Released first, then by digest.
pub(super) fn in_list_order<T: Listed>(listed: &mut [T]) {
    listed.sort_by(|a, b| a.cursor().position().cmp(&b.cursor().position()));
}

/// The page that follows `after` among `listed`, already in list order, and the cursor past it
/// when more follow.
pub(super) fn page_after<T: Listed>(
    listed: &[T],
    after: Option<&PageCursor>,
) -> (Vec<T>, Option<PageCursor>) {
    let start = after.map_or(0, |after| {
        listed.partition_point(|item| item.cursor().position() <= after.position())
    });
    let rest = &listed[start..];
    let page: Vec<T> = rest.iter().take(PAGE).cloned().collect();
    let next = (rest.len() > PAGE).then(|| page[PAGE - 1].cursor());
    (page, next)
}

pub(super) fn cause_of(quality: &CompositionQuality) -> Option<UndeterminedCause> {
    match quality {
        CompositionQuality::Complete => None,
        CompositionQuality::Partial { .. } => Some(UndeterminedCause::PartialComposition),
        CompositionQuality::Unknown { reason } => Some(match reason {
            UnknownReason::NoPackageDatabase => UndeterminedCause::NoPackageDatabase,
            UnknownReason::UnreadableDatabase { .. } => UndeterminedCause::UnreadableDatabase,
            UnknownReason::UnsupportedDatabase { .. } => UndeterminedCause::UnsupportedDatabase,
            UnknownReason::LimitCrossed { .. } => UndeterminedCause::LimitCrossed,
            UnknownReason::EscapesRoot { .. } => UndeterminedCause::EscapesRoot,
            UnknownReason::UnreadableLayer { .. } => UndeterminedCause::UnreadableLayer,
            UnknownReason::UnreadableManifest { .. } => UndeterminedCause::UnreadableManifest,
        }),
    }
}

/// How many of `listed` stand for each cause, with those `not_analysed` first; a cause none
/// stands for is left out.
pub(super) fn causes(listed: &[UndeterminedArtefact], not_analysed: u64) -> Vec<CauseCount> {
    let mut counted: BTreeMap<UndeterminedCause, u64> = BTreeMap::new();
    if not_analysed > 0 {
        counted.insert(UndeterminedCause::NotAnalysed, not_analysed);
    }
    for artefact in listed {
        *counted.entry(artefact.cause).or_default() += 1;
    }
    counted
        .into_iter()
        .map(|(cause, count)| CauseCount { cause, count })
        .collect()
}
