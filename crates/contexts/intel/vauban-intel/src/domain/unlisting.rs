use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};

/// How many advisories a feed may stop listing, whatever its share, so a small feed can lose a few.
const UNLISTED_EVEN_IN_A_SMALL_FEED: u64 = 10;

/// How many of the advisories a feed listed one complete sync may find it no longer lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlistingLimit {
    percent: u8,
}

impl UnlistingLimit {
    pub fn new(percent: u8) -> Self {
        Self { percent }
    }

    /// Whether `unlisted` of the `listed` advisories a feed kept may be found no longer listed.
    pub fn allows(&self, unlisted: u64, listed: u64) -> bool {
        let share = listed * u64::from(self.percent) / 100;
        unlisted <= share.max(UNLISTED_EVEN_IN_A_SMALL_FEED)
    }
}

impl Default for UnlistingLimit {
    fn default() -> Self {
        Self::new(10)
    }
}

/// Every id a feed lists, kept as a digest of each: a feed may list over a million.
#[derive(Debug, Default)]
pub struct Listing {
    hasher: RandomState,
    digests: HashSet<u64>,
}

impl Listing {
    pub fn add(&mut self, id: &str) {
        self.digests.insert(self.hasher.hash_one(id));
    }

    pub fn names(&self, id: &str) -> bool {
        self.digests.contains(&self.hasher.hash_one(id))
    }

    pub fn is_empty(&self) -> bool {
        self.digests.is_empty()
    }
}
