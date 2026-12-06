use std::collections::BTreeSet;

use serde_json::Value;

/// The components a supplied SBOM claims, by purl.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppliedClaims {
    purls: BTreeSet<String>,
}

#[derive(Debug, thiserror::Error)]
#[error("not a CycloneDX or SPDX JSON document: {0}")]
pub struct UnreadableSbom(String);

impl SuppliedClaims {
    pub fn read(document: &[u8]) -> Result<Self, UnreadableSbom> {
        let document: Value =
            serde_json::from_slice(document).map_err(|error| UnreadableSbom(error.to_string()))?;
        let mut purls = BTreeSet::new();
        if document["bomFormat"] == "CycloneDX" {
            claim_cyclonedx(&document["components"], &mut purls);
        } else if document["spdxVersion"].is_string() {
            claim_spdx(&document["packages"], &mut purls);
        } else {
            return Err(UnreadableSbom(
                "neither bomFormat nor spdxVersion".to_owned(),
            ));
        }
        Ok(Self { purls })
    }

    /// Claims recorded earlier, read back.
    pub fn of(purls: impl IntoIterator<Item = String>) -> Self {
        Self {
            purls: purls.into_iter().collect(),
        }
    }

    pub fn purls(&self) -> impl Iterator<Item = &str> {
        self.purls.iter().map(String::as_str)
    }
}

fn claim_cyclonedx(components: &Value, purls: &mut BTreeSet<String>) {
    for component in components.as_array().into_iter().flatten() {
        if let Some(purl) = component["purl"].as_str() {
            purls.insert(purl.to_owned());
        }
        claim_cyclonedx(&component["components"], purls);
    }
}

fn claim_spdx(packages: &Value, purls: &mut BTreeSet<String>) {
    let references = packages
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|package| package["externalRefs"].as_array())
        .flatten();
    for reference in references {
        if reference["referenceType"] == "purl"
            && let Some(purl) = reference["referenceLocator"].as_str()
        {
            purls.insert(purl.to_owned());
        }
    }
}
