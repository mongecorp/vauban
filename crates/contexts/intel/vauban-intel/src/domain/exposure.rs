use std::collections::{BTreeMap, BTreeSet};

/// An artefact's holdings under one authority, and how many of them are released.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeldCount {
    pub holdings: i64,
    pub released: i64,
}

/// An advisory as its feed files it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AdvisoryKey {
    pub feed: String,
    pub advisory_id: String,
}

/// What one artefact counts toward: its holdings, by authority, toward each advisory found in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtefactExposure {
    pub advisories: BTreeSet<AdvisoryKey>,
    pub held: BTreeMap<uuid::Uuid, HeldCount>,
}

/// By how much the holdings an advisory reaches under an authority change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposureChange {
    pub advisory: AdvisoryKey,
    pub authority: uuid::Uuid,
    pub holdings: i64,
    pub released: i64,
}

impl ArtefactExposure {
    /// What changes when the artefact counts as `now` in place of `self`, by authority, then
    /// advisory.
    pub fn changes_to(&self, now: &Self) -> Vec<ExposureChange> {
        let advisories: BTreeSet<&AdvisoryKey> = self.advisories.union(&now.advisories).collect();
        let authorities: BTreeSet<&uuid::Uuid> = self.held.keys().chain(now.held.keys()).collect();
        let mut changes = Vec::new();
        for authority in authorities {
            for advisory in &advisories {
                let (before, after) = (
                    self.counted(advisory, authority),
                    now.counted(advisory, authority),
                );
                if before != after {
                    changes.push(ExposureChange {
                        advisory: (*advisory).clone(),
                        authority: *authority,
                        holdings: after.holdings - before.holdings,
                        released: after.released - before.released,
                    });
                }
            }
        }
        changes
    }

    fn counted(&self, advisory: &AdvisoryKey, authority: &uuid::Uuid) -> HeldCount {
        if self.advisories.contains(advisory) {
            self.held.get(authority).copied().unwrap_or_default()
        } else {
            HeldCount::default()
        }
    }
}
