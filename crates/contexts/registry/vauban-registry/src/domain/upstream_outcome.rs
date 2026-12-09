use time::OffsetDateTime;

/// What asking a remote's upstream came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamOutcome {
    Reached,
    Failed,
}

/// Whether a remote's upstream answered when last asked, and since when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamStanding {
    /// Nothing has been pulled through it yet.
    Unasked,
    Reachable {
        since: OffsetDateTime,
    },
    /// Its upstream failed when last asked: what it cached is still served.
    ServingFromCache {
        since: OffsetDateTime,
    },
}

impl UpstreamStanding {
    /// The standing that when the upstream was last reached and last failed leave.
    pub fn of(reached: Option<OffsetDateTime>, failed: Option<OffsetDateTime>) -> Self {
        match (reached, failed) {
            (None, None) => Self::Unasked,
            (Some(reached), Some(failed)) if failed > reached => {
                Self::ServingFromCache { since: failed }
            }
            (Some(reached), _) => Self::Reachable { since: reached },
            (None, Some(failed)) => Self::ServingFromCache { since: failed },
        }
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[test]
    fn an_upstream_never_asked_has_no_standing_yet() {
        assert_eq!(UpstreamStanding::of(None, None), UpstreamStanding::Unasked);
    }

    #[test]
    fn an_upstream_that_answered_last_is_reachable_since_it_answered() {
        let reached = datetime!(2026-12-02 09:00 UTC);
        let failed = datetime!(2026-12-01 09:00 UTC);

        assert_eq!(
            UpstreamStanding::of(Some(reached), Some(failed)),
            UpstreamStanding::Reachable { since: reached }
        );
    }

    #[test]
    fn an_upstream_that_failed_last_leaves_the_remote_serving_from_cache_since() {
        let reached = datetime!(2026-12-01 09:00 UTC);
        let failed = datetime!(2026-12-02 09:00 UTC);

        assert_eq!(
            UpstreamStanding::of(Some(reached), Some(failed)),
            UpstreamStanding::ServingFromCache { since: failed }
        );
    }
}
