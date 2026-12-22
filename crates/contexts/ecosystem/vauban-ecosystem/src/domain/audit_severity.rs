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
