//! What a person is told of a request the framework could not read, from the refusal it wrote:
//! which part could not be read and, where the refusal names it, which field. None of the
//! framework's own text is passed on.

use axum::http::StatusCode;

const LACKS: &str = "missing field `";

/// Vauban's words for `refusal`, the framework's plain text, answered with `status`.
pub(crate) fn unreadable(status: StatusCode, refusal: &str) -> String {
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        return "The request body is too large.".into();
    }
    let (what, cause) = refusal.split_once(": ").unwrap_or((refusal, ""));
    match what {
        "Failed to deserialize the JSON body into the target type" => in_body(cause),
        "Failed to deserialize query string" => in_query(cause),
        "Invalid URL" => in_address(cause),
        "Failed to parse the request body as JSON" => "The request body is not valid JSON.".into(),
        "Request body didn't contain valid UTF-8" => {
            "The request body is not valid UTF-8 text.".into()
        }
        "Failed to buffer the request body" => "The request body did not arrive whole.".into(),
        "Expected request with `Content-Type" => {
            "Send the request body with `Content-Type: application/json`.".into()
        }
        _ => "The request cannot be read.".into(),
    }
}

fn in_body(cause: &str) -> String {
    match Named::in_cause(cause) {
        Named::Missing(field) => format!("The request body lacks the field `{field}`."),
        Named::Mistyped(field) => {
            format!("The field `{field}` of the request body cannot be read.")
        }
        Named::Nothing => "The request body cannot be read.".into(),
    }
}

fn in_query(cause: &str) -> String {
    match Named::in_cause(cause) {
        Named::Missing(field) => format!("The query lacks the parameter `{field}`."),
        Named::Mistyped(field) => format!("The parameter `{field}` of the query cannot be read."),
        Named::Nothing => "The query cannot be read.".into(),
    }
}

/// The framework names the parameter only where it also quotes the value it holds.
fn in_address(cause: &str) -> String {
    cause
        .strip_prefix("Cannot parse `")
        .and_then(|rest| rest.split_once("` with value `"))
        .map(|(parameter, _)| parameter)
        .filter(|parameter| is_field(parameter))
        .map_or_else(
            || "The address cannot be read.".into(),
            |parameter| format!("The parameter `{parameter}` of the address cannot be read."),
        )
}

/// The field a refusal's cause names, by its path from the top.
enum Named {
    Missing(String),
    Mistyped(String),
    Nothing,
}

impl Named {
    fn in_cause(cause: &str) -> Self {
        let (path, cause) = cause
            .split_once(": ")
            .filter(|(path, _)| is_field(path))
            .map_or((None, cause), |(path, cause)| (Some(path), cause));
        let lacking = cause
            .strip_prefix(LACKS)
            .and_then(|rest| rest.split_once('`'))
            .map(|(field, _)| field);
        match (path, lacking) {
            (Some(path), Some(field)) => Self::Missing(format!("{path}.{field}")),
            (None, Some(field)) => Self::Missing(field.to_owned()),
            (Some(path), None) => Self::Mistyped(path.to_owned()),
            (None, None) => Self::Nothing,
        }
    }
}

fn is_field(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-.[]".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_a_body_cut_off_did_not_arrive_whole() {
        assert_eq!(
            unreadable(
                StatusCode::BAD_REQUEST,
                "Failed to buffer the request body: connection reset"
            ),
            "The request body did not arrive whole."
        );
    }

    #[test]
    fn passes_on_nothing_of_a_refusal_it_does_not_know() {
        assert_eq!(
            unreadable(StatusCode::BAD_REQUEST, "Something the framework says"),
            "The request cannot be read."
        );
    }
}
