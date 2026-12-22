use vauban_intel_contract::{AffectedRange, AffectedUpTo};

use super::tag_name::is_comparator_set;

/// The npm range holding every version `ranges` hold, as `npm audit` reads `vulnerable_versions`;
/// none when a bound is not a version npm reads.
pub fn vulnerable_versions(ranges: &[AffectedRange]) -> Option<String> {
    let sets = ranges
        .iter()
        .map(comparator_set)
        .collect::<Option<Vec<String>>>()?;
    (!sets.is_empty()).then(|| sets.join(" || "))
}

fn comparator_set(range: &AffectedRange) -> Option<String> {
    let lower = match range.introduced.as_str() {
        "0" => None,
        introduced => Some(format!(">={introduced}")),
    };
    let upper = match &range.up_to {
        AffectedUpTo::Fixed(fixed) => Some(format!("<{fixed}")),
        AffectedUpTo::LastAffected(last) => Some(format!("<={last}")),
        AffectedUpTo::Open => None,
    };
    let set = match (lower, upper) {
        (None, None) => "*".to_owned(),
        (lower, upper) => [lower, upper]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" "),
    };
    (set == "*" || is_comparator_set(&set)).then_some(set)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from(introduced: &str, up_to: AffectedUpTo) -> AffectedRange {
        AffectedRange {
            introduced: introduced.to_owned(),
            up_to,
        }
    }

    fn fixed(version: &str) -> AffectedUpTo {
        AffectedUpTo::Fixed(version.to_owned())
    }

    fn last_affected(version: &str) -> AffectedUpTo {
        AffectedUpTo::LastAffected(version.to_owned())
    }

    #[test]
    fn a_range_fixed_in_a_version_holds_every_version_before_it_from_its_introduction() {
        assert_eq!(
            vulnerable_versions(&[from("1.0.0", fixed("1.3.0"))]),
            Some(">=1.0.0 <1.3.0".to_owned())
        );
    }

    #[test]
    fn a_range_introduced_at_zero_has_no_lower_bound() {
        assert_eq!(
            vulnerable_versions(&[from("0", fixed("1.3.0"))]),
            Some("<1.3.0".to_owned())
        );
    }

    #[test]
    fn a_range_up_to_its_last_affected_version_holds_that_version() {
        assert_eq!(
            vulnerable_versions(&[from("1.0.0", last_affected("1.2.0"))]),
            Some(">=1.0.0 <=1.2.0".to_owned())
        );
    }

    #[test]
    fn an_open_range_holds_every_later_version() {
        assert_eq!(
            vulnerable_versions(&[from("2.0.0", AffectedUpTo::Open)]),
            Some(">=2.0.0".to_owned())
        );
    }

    #[test]
    fn an_open_range_introduced_at_zero_holds_every_version() {
        assert_eq!(
            vulnerable_versions(&[from("0", AffectedUpTo::Open)]),
            Some("*".to_owned())
        );
    }

    #[test]
    fn several_ranges_are_alternatives() {
        assert_eq!(
            vulnerable_versions(&[
                from("0", fixed("1.0.1")),
                from("2.0.0", last_affected("2.0.4"))
            ]),
            Some("<1.0.1 || >=2.0.0 <=2.0.4".to_owned())
        );
    }

    #[test]
    fn a_bound_npm_does_not_read_as_a_version_renders_nothing() {
        assert_eq!(
            vulnerable_versions(&[from("0", fixed("1.0.1")), from("0", fixed("not a version"))]),
            None
        );
    }
}
