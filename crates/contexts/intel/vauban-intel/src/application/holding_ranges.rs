use super::port::FiledRange;
use crate::domain::Candidate;

/// The ranges among `filed` that hold `candidate`, one for each advisory: the one its finding is
/// read from.
pub(super) fn holding_ranges<'a>(
    candidate: &Candidate,
    filed: impl IntoIterator<Item = &'a FiledRange>,
) -> Vec<&'a FiledRange> {
    let mut holding: Vec<&FiledRange> = filed
        .into_iter()
        .filter(|filed| filed.range.affects(candidate))
        .collect();
    holding.sort_by(|one, other| {
        (&one.feed, &one.advisory_id)
            .cmp(&(&other.feed, &other.advisory_id))
            .then_with(|| one.range.reads_before(&other.range, candidate))
    });
    holding.dedup_by(|later, kept| {
        (&later.feed, &later.advisory_id) == (&kept.feed, &kept.advisory_id)
    });
    holding
}
