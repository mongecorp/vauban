use std::borrow::Borrow;

use super::port::FiledRange;
use crate::domain::Candidate;

/// The ranges among `filed` that hold `candidate`, one for each advisory: the one its finding is
/// read from.
pub(super) fn holding_ranges<'a, F: Borrow<FiledRange>>(
    candidate: &Candidate,
    filed: impl IntoIterator<Item = &'a F>,
) -> Vec<&'a F> {
    let mut holding: Vec<&F> = filed
        .into_iter()
        .filter(|filed| (*filed).borrow().range.affects(candidate))
        .collect();
    holding.sort_by(|one, other| {
        let (one, other): (&FiledRange, &FiledRange) = ((*one).borrow(), (*other).borrow());
        (&one.feed, &one.advisory_id)
            .cmp(&(&other.feed, &other.advisory_id))
            .then_with(|| one.range.reads_before(&other.range, candidate))
    });
    holding.dedup_by(|later, kept| {
        let (later, kept): (&FiledRange, &FiledRange) = ((*later).borrow(), (*kept).borrow());
        (&later.feed, &later.advisory_id) == (&kept.feed, &kept.advisory_id)
    });
    holding
}
