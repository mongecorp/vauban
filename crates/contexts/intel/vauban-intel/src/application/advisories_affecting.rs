use std::collections::HashMap;

use super::port::{FiledAdvisories, FiledAdvisory};
use crate::contract::{
    AffectedRange, AffectedUpTo, AskedPackage, PackageAdvisories, PackageAdvisoriesUnavailable,
    PackageAdvisory,
};
use crate::domain::UpperBound;

/// The advisories an audit asks about, kept to those that affect a version it names.
pub struct AdvisoriesAffecting<F> {
    filed: F,
}

impl<F> AdvisoriesAffecting<F> {
    pub fn new(filed: F) -> Self {
        Self { filed }
    }
}

impl<F: FiledAdvisories> PackageAdvisories for AdvisoriesAffecting<F> {
    async fn affecting(
        &self,
        ecosystem: &str,
        asked: &[AskedPackage],
    ) -> Result<HashMap<String, Vec<PackageAdvisory>>, PackageAdvisoriesUnavailable> {
        let names: Vec<String> = asked.iter().map(|package| package.name.clone()).collect();
        let filed = self.filed.filed_against(ecosystem, &names).await?;
        Ok(asked
            .iter()
            .filter_map(|package| {
                let advisories = affecting_package(package, &filed);
                (!advisories.is_empty()).then(|| (package.name.clone(), advisories))
            })
            .collect())
    }
}

/// Each advisory filed against `package` that holds one of its versions, every range it holds
/// there, as the first feed keeping its id files it.
fn affecting_package(package: &AskedPackage, filed: &[FiledAdvisory]) -> Vec<PackageAdvisory> {
    let mut first_feed: HashMap<&str, &str> = HashMap::new();
    let against_package: Vec<&FiledAdvisory> = filed
        .iter()
        .filter(|range| range.range.package == package.name)
        .filter(|range| *first_feed.entry(&range.id).or_insert(&range.feed) == range.feed)
        .collect();
    let mut advisories: Vec<PackageAdvisory> = Vec::new();
    for range in against_package {
        match advisories
            .iter_mut()
            .find(|advisory| advisory.id == range.id)
        {
            Some(advisory) => advisory.ranges.push(affected(range)),
            None => advisories.push(advisory(range)),
        }
    }
    advisories.retain(|advisory| {
        filed.iter().any(|range| {
            range.id == advisory.id
                && range.range.package == package.name
                && range.range.affects_any(&package.versions)
        })
    });
    advisories
}

fn advisory(range: &FiledAdvisory) -> PackageAdvisory {
    PackageAdvisory {
        id: range.id.clone(),
        title: range.summary.clone().unwrap_or_else(|| range.id.clone()),
        severity: range.severity.clone(),
        url: range.url.clone(),
        ranges: vec![affected(range)],
    }
}

fn affected(range: &FiledAdvisory) -> AffectedRange {
    AffectedRange {
        introduced: range.range.introduced.clone(),
        up_to: match &range.range.upper {
            UpperBound::Fixed(fixed) => AffectedUpTo::Fixed(fixed.clone()),
            UpperBound::LastAffected(last) => AffectedUpTo::LastAffected(last.clone()),
            UpperBound::Open => AffectedUpTo::Open,
        },
    }
}
