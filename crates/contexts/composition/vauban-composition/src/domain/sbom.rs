use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use uuid::Uuid;
use vauban_storage::contract::Digest;

use crate::contract::{Component, CompositionQuality, Licence, Occurrence};

/// An artefact's composition as a CycloneDX document, canonical: the same facts, the same bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sbom {
    document: Vec<u8>,
}

impl Sbom {
    pub const MEDIA_TYPE: &str = "application/vnd.cyclonedx+json";
    pub const FILE_NAME: &str = "sbom.cdx.json";

    pub fn canonical(
        subject: &Digest,
        facts_version: i64,
        quality: &CompositionQuality,
        occurrences: &[Occurrence],
    ) -> Self {
        let subject = subject.to_string();
        let document = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": serial_number(&subject, facts_version).urn().to_string(),
            "version": 1,
            "metadata": {
                "component": { "type": "container", "bom-ref": subject, "name": subject },
            },
            "components": components(occurrences),
            "compositions": [{ "aggregate": aggregate(quality), "assemblies": [subject] }],
        });
        Self {
            document: serde_json::to_vec(&document).expect("a JSON value always serialises"),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.document
    }
}

fn serial_number(subject: &str, facts_version: i64) -> Uuid {
    Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("{subject}?facts_version={facts_version}").as_bytes(),
    )
}

fn components(occurrences: &[Occurrence]) -> Vec<Value> {
    let mut paths: BTreeMap<&str, (&Component, BTreeSet<&str>)> = BTreeMap::new();
    for occurrence in occurrences {
        let component = &occurrence.component;
        paths
            .entry(component.purl.as_str())
            .or_insert_with(|| (component, BTreeSet::new()))
            .1
            .insert(occurrence.path.as_str());
    }
    paths
        .into_values()
        .map(|(component, paths)| described(component, paths))
        .collect()
}

fn described(component: &Component, paths: BTreeSet<&str>) -> Value {
    let mut described = json!({
        "type": "library",
        "bom-ref": component.purl,
        "name": component.name,
        "version": component.version,
        "purl": component.purl,
        "evidence": {
            "occurrences": paths
                .into_iter()
                .map(|path| json!({ "location": path }))
                .collect::<Vec<_>>(),
        },
    });
    if let Some(namespace) = &component.namespace {
        described["group"] = json!(namespace);
    }
    if let Licence::Expression(expression) = &component.licence {
        described["licenses"] = json!([{ "expression": expression }]);
    }
    described
}

fn aggregate(quality: &CompositionQuality) -> &'static str {
    match quality {
        CompositionQuality::Complete => "complete",
        CompositionQuality::Partial { .. } => "incomplete",
        CompositionQuality::Unknown { .. } => "unknown",
    }
}
