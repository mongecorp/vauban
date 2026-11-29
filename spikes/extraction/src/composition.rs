//! VADR-014: what an extraction found, and how much of the artefact it could account for.

/// `Complete` is a claim; `Partial` and `Unknown` say why the claim cannot be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Quality {
    Complete,
    Partial { reasons: Vec<String> },
    Unknown { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Component {
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
    pub architecture: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composition {
    pub quality: Quality,
    pub components: Vec<Component>,
}

impl Composition {
    pub fn unknown(reason: impl Into<String>) -> Composition {
        Composition {
            quality: Quality::Unknown {
                reason: reason.into(),
            },
            components: Vec::new(),
        }
    }
}

/// One package database's reading: what parsed, and each record that did not.
#[derive(Debug, Default)]
pub struct Reading {
    pub components: Vec<Component>,
    pub unreadable: Vec<String>,
}

impl Reading {
    /// A database with no readable record at all is not evidence of an empty image.
    pub fn into_composition(self) -> Composition {
        match (self.components.is_empty(), self.unreadable.is_empty()) {
            (_, true) => Composition {
                quality: Quality::Complete,
                components: self.components,
            },
            (true, false) => Composition::unknown(format!(
                "no readable record: {}",
                self.unreadable.join("; ")
            )),
            (false, false) => Composition {
                quality: Quality::Partial {
                    reasons: self.unreadable,
                },
                components: self.components,
            },
        }
    }
}
