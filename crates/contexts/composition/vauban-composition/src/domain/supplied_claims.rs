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

/// The property in which Trivy states a component's source package.
const TRIVY_SOURCE_NAME: &str = "aquasecurity:trivy:SrcName";

/// How Trivy states a package's source package in SPDX: `built package from: <name> <version>`.
const TRIVY_SOURCE_INFO: &str = "built package from: ";

fn claim_cyclonedx(components: &Value, purls: &mut BTreeSet<String>) {
    for component in components.as_array().into_iter().flatten() {
        if let Some(purl) = component["purl"].as_str() {
            purls.insert(with_source(&written(purl), trivy_source_name(component)));
        }
        claim_cyclonedx(&component["components"], purls);
    }
}

fn trivy_source_name(component: &Value) -> Option<&str> {
    component["properties"]
        .as_array()?
        .iter()
        .find(|property| property["name"] == TRIVY_SOURCE_NAME)?["value"]
        .as_str()
}

fn claim_spdx(packages: &Value, purls: &mut BTreeSet<String>) {
    for package in packages.as_array().into_iter().flatten() {
        let source = trivy_source_info(package);
        let references = package["externalRefs"].as_array().into_iter().flatten();
        for reference in references {
            if reference["referenceType"] == "purl"
                && let Some(purl) = reference["referenceLocator"].as_str()
            {
                purls.insert(with_source(&written(purl), source));
            }
        }
    }
}

fn trivy_source_info(package: &Value) -> Option<&str> {
    let built_from = package["sourceInfo"]
        .as_str()?
        .strip_prefix(TRIVY_SOURCE_INFO)?;
    built_from.split(' ').next().filter(|name| !name.is_empty())
}

/// `purl` as Vauban writes one it read itself: every byte outside printable ASCII percent-encoded.
fn written(purl: &str) -> String {
    purl.bytes()
        .map(|byte| match byte {
            b'!'..=b'~' => char::from(byte).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// `purl` with `source` as its `upstream` qualifier, unless it names one already.
fn with_source(purl: &str, source: Option<&str>) -> String {
    let Some(source) = source else {
        return purl.to_owned();
    };
    let qualifiers = purl.split_once('?').map(|(_, qualifiers)| qualifiers);
    let names_one = qualifiers.is_some_and(|qualifiers| {
        qualifiers
            .split('&')
            .any(|qualifier| qualifier.starts_with("upstream="))
    });
    if names_one {
        return purl.to_owned();
    }
    let joint = if qualifiers.is_some() { '&' } else { '?' };
    format!("{purl}{joint}upstream={}", percent_encoded(source))
}

/// What a purl qualifier value may hold as it is; any other byte is percent-encoded.
fn percent_encoded(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}
