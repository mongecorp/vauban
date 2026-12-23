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
