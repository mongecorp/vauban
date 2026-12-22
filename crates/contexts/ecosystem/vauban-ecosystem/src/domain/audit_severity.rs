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
            None if is_titled(word) => (
                "high",
                Some(format!(
                    "its source states {word}, a severity npm does not rank"
                )),
            ),
            None => (
                "high",
                Some("its source states a severity npm does not rank".to_owned()),
            ),
        },
    }
}

/// The longest severity word a title names.
const LONGEST_TITLED_WORD: usize = 32;

/// Whether a title can name `word`: short, and printable ASCII without a space.
fn is_titled(word: &str) -> bool {
    word.len() <= LONGEST_TITLED_WORD && word.chars().all(|character| character.is_ascii_graphic())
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
    fn names_a_short_printable_word_its_source_states() {
        assert_eq!(
            told_severity(Some("IMPORTANT")).1,
            Some("its source states IMPORTANT, a severity npm does not rank".to_owned())
        );
    }

    #[test]
    fn leaves_out_a_word_longer_than_a_title_can_carry() {
        assert_eq!(
            told_severity(Some(&"X".repeat(33))).1,
            Some("its source states a severity npm does not rank".to_owned())
        );
    }

    #[test]
    fn leaves_out_a_word_with_a_character_a_title_cannot_print() {
        assert_eq!(
            told_severity(Some("SEV\nERE")).1,
            Some("its source states a severity npm does not rank".to_owned())
        );
    }

    #[test]
    fn a_word_npm_does_not_rank_states_no_severity() {
        assert_eq!(audit_severity("IMPORTANT"), None);
    }
}
