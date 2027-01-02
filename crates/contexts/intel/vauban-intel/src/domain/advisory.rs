use serde::Deserialize;
use time::OffsetDateTime;

use crate::contract::BaseScore;

/// A vulnerability record in the OSV shape, as one feed asserted it.
#[derive(Debug, Clone, PartialEq)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub modified: OffsetDateTime,
    /// As the feed states it, e.g. `HIGH`; many distribution records state none.
    pub severity: Option<String>,
    /// The highest base score of the CVSS vectors the record states.
    pub score: Option<BaseScore>,
    /// Whether it reports no vulnerability, only that a package is no longer maintained or a notice
    /// about it.
    pub is_informational: bool,
    pub ranges: Vec<AdvisoryRange>,
    /// The record as the feed published it.
    pub document: Vec<u8>,
}

/// One affected range, normalised out of the record so it can be joined on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryRange {
    /// As OSV names it, distribution release included: `Debian:12`, `npm`.
    pub ecosystem: String,
    pub package: String,
    pub introduced: String,
    pub upper: UpperBound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpperBound {
    Fixed(String),
    LastAffected(String),
    Open,
}

impl UpperBound {
    /// The version the fix landed in, where the feed states one.
    pub fn fixed_version(&self) -> Option<&str> {
        match self {
            Self::Fixed(version) => Some(version),
            Self::LastAffected(_) | Self::Open => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not an OSV record: {0}")]
pub struct InvalidAdvisory(pub String);

#[derive(Deserialize)]
struct ListedRecord {
    id: String,
}

#[derive(Deserialize)]
struct OsvRecord {
    id: String,
    #[serde(with = "time::serde::rfc3339")]
    modified: OffsetDateTime,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
    database_specific: Option<OsvDatabaseSpecific>,
    withdrawn: Option<String>,
}

/// A `CVSS_V2`, `CVSS_V3` or `CVSS_V4` vector; other kinds state no CVSS score.
#[derive(Deserialize)]
struct OsvSeverity {
    #[serde(rename = "type")]
    kind: String,
    score: String,
}

#[derive(Deserialize)]
struct OsvDatabaseSpecific {
    severity: Option<String>,
}

#[derive(Deserialize)]
struct OsvAffected {
    package: Option<OsvPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
    database_specific: Option<AffectedDatabaseSpecific>,
}

/// What RustSec says an advisory is where it reports no vulnerability.
#[derive(Deserialize)]
struct AffectedDatabaseSpecific {
    informational: Option<String>,
}

#[derive(Deserialize)]
struct OsvPackage {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct OsvRange {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<OsvEvent>,
}

/// One of `introduced`, `fixed` or `last_affected`; a `limit` bounds git ranges only.
#[derive(Deserialize)]
struct OsvEvent {
    introduced: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
}

impl Advisory {
    /// The id an OSV record names, even one that cannot be read as an advisory.
    pub fn listed_id(document: &[u8]) -> Option<String> {
        serde_json::from_slice::<ListedRecord>(document)
            .ok()
            .map(|record| record.id)
    }

    pub fn from_osv(document: &[u8]) -> Result<Self, InvalidAdvisory> {
        let record: OsvRecord =
            serde_json::from_slice(document).map_err(|error| InvalidAdvisory(error.to_string()))?;
        let ranges = if record.withdrawn.is_some() {
            vec![]
        } else {
            record.affected.iter().flat_map(ranges_of).collect()
        };
        Ok(Self {
            id: record.id,
            aliases: record.aliases,
            modified: record.modified,
            severity: record
                .database_specific
                .and_then(|specific| specific.severity),
            score: highest_base_score(&record.severity),
            is_informational: is_informational(&record.affected),
            ranges,
            document: document.to_vec(),
        })
    }
}

/// An unsound crate is a vulnerability yet to be exploited, so it does not count as informational.
fn is_informational(affected: &[OsvAffected]) -> bool {
    !affected.is_empty()
        && affected.iter().all(|affected| {
            affected
                .database_specific
                .as_ref()
                .and_then(|specific| specific.informational.as_deref())
                .is_some_and(|said| matches!(said, "unmaintained" | "notice"))
        })
}

/// A vector that cannot be read states no score.
fn highest_base_score(severity: &[OsvSeverity]) -> Option<BaseScore> {
    severity
        .iter()
        .filter(|stated| matches!(stated.kind.as_str(), "CVSS_V2" | "CVSS_V3" | "CVSS_V4"))
        .filter_map(|stated| base_metrics(&stated.score).parse::<cvss::Cvss>().ok())
        .filter_map(|vector| BaseScore::new(vector.score()))
        .max()
}

/// The metrics a CVSS v4 vector's base score is computed from, in the order the vector states them.
const CVSS_V4_BASE_METRICS: [&str; 11] = [
    "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
];

/// `vector` without the metrics a CVSS v4 score would also weigh: threat, environmental and
/// supplemental ones. Earlier versions already score their base metrics alone.
fn base_metrics(vector: &str) -> String {
    let Some(metrics) = vector.strip_prefix("CVSS:4.0/") else {
        return vector.to_owned();
    };
    let base = metrics.split('/').filter(|metric| {
        metric
            .split_once(':')
            .is_some_and(|(name, _)| CVSS_V4_BASE_METRICS.contains(&name))
    });
    std::iter::once("CVSS:4.0")
        .chain(base)
        .collect::<Vec<_>>()
        .join("/")
}

/// Git ranges name commits, which no component carries, so only version ranges are kept.
fn ranges_of(affected: &OsvAffected) -> Vec<AdvisoryRange> {
    let Some(package) = &affected.package else {
        return vec![];
    };
    affected
        .ranges
        .iter()
        .filter(|range| range.kind != "GIT")
        .flat_map(|range| intervals(&range.events))
        .map(|(introduced, upper)| AdvisoryRange {
            ecosystem: package.ecosystem.clone(),
            package: package.name.clone(),
            introduced,
            upper,
        })
        .collect()
}

/// Each `introduced` opens an interval that the next `fixed` or `last_affected` closes.
fn intervals(events: &[OsvEvent]) -> Vec<(String, UpperBound)> {
    let mut intervals = Vec::new();
    let mut opened: Option<&String> = None;
    for event in events {
        match (opened, &event.introduced, upper_bound(event)) {
            (None, Some(introduced), _) => opened = Some(introduced),
            (Some(introduced), _, Some(upper)) => {
                intervals.push((introduced.clone(), upper));
                opened = None;
            }
            _ => {}
        }
    }
    if let Some(introduced) = opened {
        intervals.push((introduced.clone(), UpperBound::Open));
    }
    intervals
}

fn upper_bound(event: &OsvEvent) -> Option<UpperBound> {
    match (&event.fixed, &event.last_affected) {
        (Some(fixed), _) => Some(UpperBound::Fixed(fixed.clone())),
        (None, Some(last_affected)) => Some(UpperBound::LastAffected(last_affected.clone())),
        (None, None) => None,
    }
}
