use axum::http::{HeaderMap, HeaderValue, header};

use crate::domain::SessionSecret;

/// `__Host-`: a browser takes it only from this exact origin, never from a sibling host.
const NAME: &str = "__Host-vauban_session";

pub fn secret_of(headers: &HeaderMap) -> Option<SessionSecret> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == NAME)
        .and_then(|(_, value)| SessionSecret::from_cookie(value))
}

pub fn set(secret: &SessionSecret) -> HeaderValue {
    attributes(&secret.to_cookie(), "")
}

pub fn clear() -> HeaderValue {
    attributes("", "; Max-Age=0")
}

fn attributes(value: &str, expiry: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{NAME}={value}; Path=/; Secure; HttpOnly; SameSite=Lax{expiry}"
    ))
    .expect("a cookie of base64url and fixed attributes is a valid header")
}
