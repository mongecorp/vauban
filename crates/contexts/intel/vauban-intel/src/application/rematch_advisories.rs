use std::collections::BTreeSet;

use vauban_composition::contract::ComponentsNamed;

use super::affected_versions::affected_versions;
use super::port::{AdvisorySetDeltas, FindingsByAdvisory, MatchingError, MatchingTurns};

/// An advisory set whose delta was matched, and the artefacts whose findings it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rematched {
    pub advisory_set: i64,
    pub touched: Vec<String>,
}

/// How many advisories a set is matched with at a time: memory follows the page, not the set.
pub const ADVISORIES_PER_PAGE: usize = 1_000;
/// How many pages a match logs its progress after.
const PAGES_PER_PROGRESS: usize = 50;

/// Matches each committed set's changed advisories across every recorded artefact, oldest set
/// first, `page` advisories at a time, each decided once per component version held; running a set's delta again changes nothing, and a set
/// is marked matched only once its last page is.
pub async fn rematch_advisories(
    deltas: &impl AdvisorySetDeltas,
    components: &impl ComponentsNamed,
    findings: &impl FindingsByAdvisory,
    turns: &impl MatchingTurns,
    page: usize,
) -> Result<Vec<Rematched>, MatchingError> {
    let page = page.max(1);
    let mut rematched = Vec::new();
    for set in deltas.unmatched().await? {
        let changed = deltas.changed_count(set).await?;
        tracing::info!(
            set,
            changed,
            pages = changed.div_ceil(page as u64),
            "matching an advisory set"
        );
        let mut touched = BTreeSet::new();
        let mut after = None;
        let mut as_of = None;
        let mut pages = 0;
        loop {
            let _turn = turns.exclusive().await?;
            let changed = deltas.changed_in(set, after.as_ref(), page).await?;
            let affected = affected_versions(components, &changed.ranges).await?;
            touched.extend(
                findings
                    .replace_affected(&changed.advisories, &affected)
                    .await?,
            );
            as_of.get_or_insert(changed.as_of);
            if changed.advisories.len() < page {
                break;
            }
            after = changed.advisories.last().cloned();
            pages += 1;
            if let Some(last) = after.as_ref().filter(|_| pages % PAGES_PER_PROGRESS == 0) {
                tracing::info!(set, pages, feed = %last.feed, advisory = %last.id, "matching an advisory set");
            }
        }
        if let Some(as_of) = as_of {
            deltas.rematched(set, as_of).await?;
        }
        rematched.push(Rematched {
            advisory_set: set,
            touched: touched.into_iter().collect(),
        });
    }
    Ok(rematched)
}
