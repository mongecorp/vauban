use serde::{Deserialize, Serialize};

/// A package, identified by its purl; the same purl in two artefacts is the same component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub purl: String,
    pub purl_type: String,
    pub namespace: Option<String>,
    pub name: String,
    pub version: String,
    pub licence: Licence,
    /// The source package it was built from, where its distribution's advisories are keyed.
    #[serde(default)]
    pub source: Option<String>,
}

/// An SPDX expression kept whole, or a licence nobody could determine (VFR-14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "expression", rename_all = "snake_case")]
pub enum Licence {
    Expression(String),
    Undetermined,
}

/// A component found at a path of an artefact, in the layer that wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Occurrence {
    pub component: Component,
    pub path: String,
    pub layer: String,
}
