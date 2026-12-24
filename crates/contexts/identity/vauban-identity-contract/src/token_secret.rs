/// The length of a token's secret as a client holds it: 32 bytes, URL-safe base64 unpadded.
const SECRET_LENGTH: usize = 43;

/// What a client that sent a token's secret as its bearer token is told to do instead.
pub const EXCHANGE_THE_SECRET: &str = "A token's secret is not a bearer token: exchange it at /v2/token first, with your name and the secret as Basic credentials, and send the token it answers.";

/// Whether `text` has the shape of a token's secret, which `/v2/token` exchanges for a bearer
/// token and which is no bearer token itself.
pub fn is_token_secret(text: &str) -> bool {
    text.len() == SECRET_LENGTH
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_as_minted_has_the_shape_of_one() {
        assert!(is_token_secret(
            "shaped-like-a-token-secret-and-nothing-more"
        ));
    }

    #[test]
    fn a_signed_bearer_token_has_not() {
        assert!(!is_token_secret(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"
        ));
    }

    #[test]
    fn text_of_another_length_has_not() {
        assert!(!is_token_secret("an-expired-token"));
    }
}
