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
        Ok(Self {
            purls: own_sources_where_others_name_theirs(purls),
        })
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

/// The kinds of package whose advisories are filed under their source package.
const BUILT_FROM_A_SOURCE: [&str; 2] = ["pkg:deb/", "pkg:apk/"];

/// Where some claims of a kind name their source package, as syft does where it differs, each
/// of that kind naming none is its own.
fn own_sources_where_others_name_theirs(purls: BTreeSet<String>) -> BTreeSet<String> {
    let names_theirs: Vec<&str> = BUILT_FROM_A_SOURCE
        .into_iter()
        .filter(|kind| {
            purls
                .iter()
                .any(|purl| purl.starts_with(kind) && names_its_source(purl))
        })
        .collect();
    purls
        .into_iter()
        .map(|purl| {
            let is_its_own =
                names_theirs.iter().any(|kind| purl.starts_with(kind)) && !names_its_source(&purl);
            match package_name(&purl).filter(|_| is_its_own) {
                Some(name) => with_source(&purl, Some(&name)),
                None => purl,
            }
        })
        .collect()
}

fn names_its_source(purl: &str) -> bool {
    purl.split_once('?').is_some_and(|(_, qualifiers)| {
        qualifiers
            .split('&')
            .any(|qualifier| qualifier.starts_with("upstream="))
    })
}

/// The name a purl gives its package, decoded.
fn package_name(purl: &str) -> Option<String> {
    let identity = purl.split(['?', '#']).next()?;
    let (path, _) = identity.rsplit_once('@')?;
    let name = path.rsplit('/').next()?;
    Some(decoded(name))
}

fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escaped = (bytes[at] == b'%')
            .then(|| text.get(at + 1..at + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escaped {
            Some(byte) => {
                decoded.push(byte);
                at += 3;
            }
            None => {
                decoded.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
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
