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

/// What an artefact's findings of an advisory say of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FoundFacts {
    /// As the feed states it; none when it states none.
    pub severity: Option<String>,
    /// A fix is published for a component of the artefact; none while whether the artefact was
    /// counted as fixed is unknown.
    pub is_fixed: Option<bool>,
}

/// What one artefact counts toward: its holdings, by authority, toward each advisory found in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtefactExposure {
    pub advisories: BTreeMap<AdvisoryKey, FoundFacts>,
    pub held: BTreeMap<uuid::Uuid, HeldCount>,
}

/// By how much the holdings an advisory reaches under an authority change, and what the artefact
/// now says of it; none once it is not found there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposureChange {
    pub advisory: AdvisoryKey,
    pub authority: uuid::Uuid,
    pub holdings: i64,
    pub released: i64,
    /// Of the holdings, those a fix is published for.
    pub fixed: i64,
    pub found: Option<FoundFacts>,
}

impl ArtefactExposure {
    /// Leaves unknown whether each advisory is fixed when it was in `before`, since what was
    /// counted of it cannot be told; only counting everything again settles it.
    pub fn leaving_unknown_as_in(mut self, before: &Self) -> Self {
        for (advisory, found) in &mut self.advisories {
            if before
                .advisories
                .get(advisory)
                .is_some_and(|counted| counted.is_fixed.is_none())
            {
                found.is_fixed = None;
            }
        }
        self
    }

    /// What changes when the artefact counts as `now` in place of `self`, by authority, then
    /// advisory.
    pub fn changes_to(&self, now: &Self) -> Vec<ExposureChange> {
        let advisories: BTreeSet<&AdvisoryKey> = self
            .advisories
            .keys()
            .chain(now.advisories.keys())
            .collect();
        let authorities: BTreeSet<&uuid::Uuid> = self.held.keys().chain(now.held.keys()).collect();
        let mut changes = Vec::new();
        for authority in authorities {
            for advisory in &advisories {
                let found = now.advisories.get(*advisory);
                let (before, after) = (
                    self.counted(advisory, authority),
                    now.counted(advisory, authority),
                );
                if before != after || self.advisories.get(*advisory) != found {
                    changes.push(ExposureChange {
                        advisory: (*advisory).clone(),
                        authority: *authority,
                        holdings: after.holdings - before.holdings,
                        released: after.released - before.released,
                        fixed: now.fixed(advisory, authority) - self.fixed(advisory, authority),
                        found: found.cloned(),
                    });
                }
            }
        }
        changes
    }

    fn counted(&self, advisory: &AdvisoryKey, authority: &uuid::Uuid) -> HeldCount {
        if self.advisories.contains_key(advisory) {
            self.held.get(authority).copied().unwrap_or_default()
        } else {
            HeldCount::default()
        }
    }

    fn fixed(&self, advisory: &AdvisoryKey, authority: &uuid::Uuid) -> i64 {
        match self.advisories.get(advisory) {
            Some(found) if found.is_fixed == Some(true) => {
                self.counted(advisory, authority).holdings
            }
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTHORITY: uuid::Uuid = uuid::Uuid::from_u128(1);

    fn exposure(is_fixed: Option<bool>, holdings: i64) -> ArtefactExposure {
        let advisory = AdvisoryKey {
            feed: "osv".to_owned(),
            advisory_id: "GHSA-1".to_owned(),
        };
        let found = FoundFacts {
            severity: None,
            is_fixed,
        };
        let count = HeldCount {
            holdings,
            released: 0,
        };
        ArtefactExposure {
            advisories: BTreeMap::from([(advisory, found)]),
            held: BTreeMap::from([(AUTHORITY, count)]),
        }
    }

    #[test]
    fn a_fix_published_counts_every_holding_of_the_artefact() {
        let changes = exposure(Some(false), 2).changes_to(&exposure(Some(true), 2));

        assert_eq!((changes[0].holdings, changes[0].fixed), (0, 2));
    }

    #[test]
    fn a_fix_unknown_before_stays_unknown_and_changes_no_fixes() {
        let before = exposure(None, 1);

        let now = exposure(Some(true), 2).leaving_unknown_as_in(&before);
        let changes = before.changes_to(&now);

        assert_eq!(now, exposure(None, 2));
        assert_eq!((changes[0].holdings, changes[0].fixed), (1, 0));
    }
}
