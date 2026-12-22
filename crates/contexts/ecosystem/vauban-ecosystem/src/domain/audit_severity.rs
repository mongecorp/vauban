/// The severity `npm audit` ranks for a feed's word: none for a word outside npm's five.
pub fn audit_severity(stated: &str) -> Option<&'static str> {
    match stated.to_ascii_lowercase().as_str() {
        "info" => Some("info"),
        "low" => Some("low"),
        "moderate" | "medium" => Some("moderate"),
        "high" => Some("high"),
        "critical" => Some("critical"),
        _ => None,
    }
}

/// The severity `npm audit` is told of an advisory, and what its title adds when that severity
/// is not its source's: `high`, the word npm itself applies to an advisory without one.
pub fn told_severity(stated: Option<&str>) -> (&'static str, Option<String>) {
    match stated {
        None => ("high", Some("no severity stated by its source".to_owned())),
        Some(word) => match audit_severity(word) {
            Some(ranked) => (ranked, None),
            None => (
                "high",
                Some(format!(
                    "its source states {word}, a severity npm does not rank"
                )),
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_of_npm_s_five_words_is_ranked_as_itself_whatever_its_case() {
        assert_eq!(
            ["INFO", "Low", "moderate", "HIGH", "Critical"].map(audit_severity),
            [
                Some("info"),
                Some("low"),
                Some("moderate"),
                Some("high"),
                Some("critical")
            ]
        );
    }

    #[test]
    fn a_medium_severity_is_ranked_moderate() {
        assert_eq!(audit_severity("MEDIUM"), Some("moderate"));
    }

    #[test]
    fn a_word_npm_does_not_rank_states_no_severity() {
        assert_eq!(audit_severity("IMPORTANT"), None);
    }
}
