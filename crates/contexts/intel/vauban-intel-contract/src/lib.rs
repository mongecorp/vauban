//! What a context intel depends on may ask of it: the advisories filed against the packages a
//! client names.

use std::collections::HashMap;
use std::future::Future;

/// The advisories the feeds file against packages, as an audit asks of them.
pub trait PackageAdvisories: Send + Sync {
    /// Each asked package's advisories that affect at least one of its versions, by package name;
    /// a package absent from the answer has none.
    fn affecting(
        &self,
        ecosystem: &str,
        asked: &[AskedPackage],
    ) -> impl Future<
        Output = Result<HashMap<String, Vec<PackageAdvisory>>, PackageAdvisoriesUnavailable>,
    > + Send;
}

/// A package, by the name its ecosystem's feeds file it under, and the versions asked of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskedPackage {
    pub name: String,
    pub versions: Vec<String>,
}

/// An advisory as filed against one package: every range it holds affected there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageAdvisory {
    pub id: String,
    /// The record's summary, or its id where it states none.
    pub title: String,
    /// As the feed states it (`HIGH`, `MODERATE`), never inferred.
    pub severity: Option<String>,
    /// The record's advisory reference, else its first reference.
    pub url: Option<String>,
    pub ranges: Vec<AffectedRange>,
}

/// The versions from `introduced` (`0` for every one) up to `up_to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedRange {
    pub introduced: String,
    pub up_to: AffectedUpTo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AffectedUpTo {
    /// Every version before this one.
    Fixed(String),
    /// Every version up to and including this one.
    LastAffected(String),
    /// Every later version.
    Open,
}

#[derive(Debug, thiserror::Error)]
#[error("the advisories are unavailable: {0}")]
pub struct PackageAdvisoriesUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);
