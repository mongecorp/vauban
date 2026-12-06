use std::collections::BTreeMap;

use super::SuppliedSbom;

/// Where a supplied SBOM and extraction disagree, by purl: recorded, never resolved (T10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Divergence {
    None,
    SuppliedSubset {
        only_extracted: Vec<String>,
    },
    SuppliedSuperset {
        only_supplied: Vec<String>,
    },
    Different {
        only_extracted: Vec<String>,
        only_supplied: Vec<String>,
    },
}

/// Compares packages by purl without qualifiers or subpath: a `distro=` or `arch=` written
/// differently is the same package.
pub fn reconcile(supplied: &SuppliedSbom, extracted: &[String]) -> Divergence {
    let supplied = by_package(supplied.purls());
    let extracted = by_package(extracted.iter().map(String::as_str));
    let only_extracted = absent_from(&extracted, &supplied);
    let only_supplied = absent_from(&supplied, &extracted);
    match (only_extracted.is_empty(), only_supplied.is_empty()) {
        (true, true) => Divergence::None,
        (false, true) => Divergence::SuppliedSubset { only_extracted },
        (true, false) => Divergence::SuppliedSuperset { only_supplied },
        (false, false) => Divergence::Different {
            only_extracted,
            only_supplied,
        },
    }
}

fn by_package<'a>(purls: impl Iterator<Item = &'a str>) -> BTreeMap<&'a str, &'a str> {
    purls
        .map(|purl| (purl.split(['?', '#']).next().unwrap_or(purl), purl))
        .collect()
}

fn absent_from(side: &BTreeMap<&str, &str>, other: &BTreeMap<&str, &str>) -> Vec<String> {
    side.iter()
        .filter(|(package, _)| !other.contains_key(*package))
        .map(|(_, purl)| (*purl).to_owned())
        .collect()
}
