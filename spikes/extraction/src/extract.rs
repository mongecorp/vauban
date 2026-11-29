//! From an image's layers to its composition, with the quality stated rather than implied.

use std::time::Duration;

use crate::composition::{Composition, Quality, Reading};
use crate::layers::{self, Filesystem};
use crate::{apk, dpkg, rpm};

/// §8.3 T1: every bound is explicit, and crossing one makes the composition `Unknown`.
#[derive(Debug, Clone)]
pub struct Limits {
    pub inflated_bytes: u64,
    pub entries: usize,
    pub path_depth: usize,
    pub database_bytes: u64,
    pub duration: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            inflated_bytes: 8 << 30,
            entries: 1_000_000,
            path_depth: 64,
            database_bytes: 512 << 20,
            duration: Duration::from_secs(120),
        }
    }
}

pub fn extract<'a>(layers: impl IntoIterator<Item = &'a [u8]>, limits: &Limits) -> Composition {
    match layers::apply(layers, limits) {
        Ok(filesystem) => read_databases(&filesystem),
        Err(error) => Composition::unknown(error.to_string()),
    }
}

fn read_databases(filesystem: &Filesystem) -> Composition {
    let readings: Vec<Composition> = [
        dpkg::read(filesystem),
        apk::read(filesystem),
        rpm::read(filesystem),
    ]
    .into_iter()
    .flatten()
    .map(Reading::into_composition)
    .collect();
    if let Some(reason) = rpm::unsupported(filesystem) {
        return Composition::unknown(reason);
    }
    if readings.is_empty() {
        return Composition::unknown("no package database found");
    }
    merge(readings)
}

/// Several databases in one image: the components add up, the worst quality wins.
fn merge(readings: Vec<Composition>) -> Composition {
    let mut components = Vec::new();
    let mut reasons = Vec::new();
    for reading in readings {
        match reading.quality {
            Quality::Unknown { reason } => return Composition::unknown(reason),
            Quality::Partial { reasons: partial } => reasons.extend(partial),
            Quality::Complete => {}
        }
        components.extend(reading.components);
    }
    components.sort();
    components.dedup();
    let quality = if reasons.is_empty() {
        Quality::Complete
    } else {
        Quality::Partial { reasons }
    };
    Composition {
        quality,
        components,
    }
}
