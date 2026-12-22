//! The short bearer token `/v2/token` answers and the registry reads back: HS256 under a keyring
//! held in a Secret, naming a principal and the Vauban token it came from.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::time::Instant;
use vauban_identity_contract::{
    BasicCredentials, BasicSignIn, Caller, Identity, IdentityError, PrincipalId,
};

use crate::application::{
    ExchangeAttempt, ExchangeError, LiveToken, SignInThrottle, Tokens, exchange_token,
};
use crate::domain::{TokenScope, TokenSecret};

/// How long a bearer token is good for; revocation binds sooner, through the token it names.
pub const BEARER_LIFETIME: Duration = Duration::from_secs(300);

const ISSUER: &str = "vauban";

/// The fewest bytes a signing key holds.
const SHORTEST_KEY: usize = 32;

type HmacSha256 = Hmac<Sha256>;

/// Signing keys by id: the first listed signs, every listed one verifies, so a key is rotated by
/// listing a new one first and dropping the old once nothing it signed is still live.
#[derive(Clone)]
pub struct SigningKeys(Vec<(String, Vec<u8>)>);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidSigningKeys {
    #[error("signing keys are `id=key` pairs, comma-separated, and at least one")]
    Shape,
    #[error("signing key `{0}` is not base64, or holds fewer than {SHORTEST_KEY} bytes")]
    Key(String),
}

impl FromStr for SigningKeys {
    type Err = InvalidSigningKeys;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let keys = text
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                let (id, encoded) = entry.split_once('=').ok_or(InvalidSigningKeys::Shape)?;
                let key = URL_SAFE_NO_PAD
                    .decode(encoded.trim_end_matches('='))
                    .or_else(|_| STANDARD.decode(encoded))
                    .ok()
                    .filter(|key| key.len() >= SHORTEST_KEY)
                    .ok_or_else(|| InvalidSigningKeys::Key(id.to_owned()))?;
                Ok((id.to_owned(), key))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if keys.is_empty() {
            return Err(InvalidSigningKeys::Shape);
        }
        Ok(Self(keys))
    }
}

impl fmt::Debug for SigningKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<_> = self.0.iter().map(|(id, _)| id.as_str()).collect();
        write!(formatter, "SigningKeys({ids:?})")
    }
}

#[derive(Serialize, Deserialize)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Serialize, Deserialize)]
struct Claims {
    iss: String,
    sub: uuid::Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    tid: Option<uuid::Uuid>,
    iat: u64,
    exp: u64,
}

fn seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn mac(key: &[u8]) -> HmacSha256 {
    HmacSha256::new_from_slice(key).expect("HMAC takes a key of any length")
}

fn encoded<T: Serialize>(part: &T) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(part).expect("a header or claims serialise"))
}

impl SigningKeys {
    /// A bearer token for `principal`, by way of the Vauban token `token`; none when anonymous.
    pub fn issue(&self, principal: PrincipalId, token: Option<uuid::Uuid>) -> String {
        let (kid, key) = &self.0[0];
        let header = Header {
            alg: "HS256".to_owned(),
            typ: "JWT".to_owned(),
            kid: kid.clone(),
        };
        let now = seconds_now();
        let claims = Claims {
            iss: ISSUER.to_owned(),
            sub: principal.as_uuid(),
            tid: token,
            iat: now,
            exp: now + BEARER_LIFETIME.as_secs(),
        };
        let signed = format!("{}.{}", encoded(&header), encoded(&claims));
        let mut signature = mac(key);
        signature.update(signed.as_bytes());
        let signature = URL_SAFE_NO_PAD.encode(signature.finalize().into_bytes());
        format!("{signed}.{signature}")
    }

    /// The claims of a bearer token one of these keys signed, unexpired; none otherwise.
    fn verify(&self, bearer: &str) -> Option<Claims> {
        let (signed, signature) = bearer.rsplit_once('.')?;
        let (header, claims) = signed.split_once('.')?;
        let header: Header = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
        if header.alg != "HS256" {
            return None;
        }
        let (_, key) = self.0.iter().find(|(id, _)| *id == header.kid)?;
        let mut expected = mac(key);
        expected.update(signed.as_bytes());
        expected
            .verify_slice(&URL_SAFE_NO_PAD.decode(signature).ok()?)
            .ok()?;
        let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).ok()?).ok()?;
        (claims.iss == ISSUER && claims.exp > seconds_now()).then_some(claims)
    }
}

/// Who a registry request is: the bearer token verified, and the Vauban token it names still
/// live, looked up behind a cache no longer than the decision cache's.
pub struct TokenIdentity<K> {
    tokens: K,
    keys: SigningKeys,
    lifetime: Duration,
    looked_up: Mutex<HashMap<uuid::Uuid, (Option<LiveToken>, Instant)>>,
}

impl<K> TokenIdentity<K> {
    pub fn new(tokens: K, keys: SigningKeys, lifetime: Duration) -> Self {
        Self {
            tokens,
            keys,
            lifetime: lifetime.min(crate::infrastructure::decision_cache::LONGEST_LIFETIME),
            looked_up: Mutex::new(HashMap::new()),
        }
    }
}

impl<K: Tokens> TokenIdentity<K> {
    async fn live(&self, token: uuid::Uuid) -> Result<Option<LiveToken>, IdentityError> {
        let now = Instant::now();
        let kept = self
            .looked_up
            .lock()
            .expect("no lookup panics holding the cache")
            .get(&token)
            .filter(|(_, expires)| now < *expires)
            .map(|(live, _)| live.clone());
        if let Some(live) = kept {
            return Ok(live);
        }
        let live = self
            .tokens
            .live(token)
            .await
            .map_err(|error| IdentityError::Unavailable(Box::new(error)))?;
        self.looked_up
            .lock()
            .expect("no lookup panics holding the cache")
            .insert(token, (live.clone(), now + self.lifetime));
        Ok(live)
    }
}

impl<K: Tokens> Identity for TokenIdentity<K> {
    async fn resolve(&self, bearer: &str) -> Result<Option<Caller>, IdentityError> {
        let Some(claims) = self.keys.verify(bearer) else {
            return Ok(None);
        };
        let principal = PrincipalId::from_uuid(claims.sub);
        let Some(token) = claims.tid else {
            return Ok((principal == PrincipalId::ANONYMOUS).then(Caller::anonymous));
        };
        let Some(live) = self.live(token).await? else {
            return Ok(None);
        };
        if live.owner != principal {
            return Ok(None);
        }
        Ok(Some(caller_through(live)))
    }
}

/// The caller a live token names: its owner, as far as its scope reaches, through it.
fn caller_through(live: LiveToken) -> Caller {
    let caller = match live.scope {
        TokenScope::Everything => Caller::unscoped(live.owner),
        TokenScope::Only(pairs) => Caller::scoped(live.owner, pairs),
    };
    caller.through(live.id)
}

/// Resolves a Vauban token's secret sent as the bearer itself, as npm sends `_authToken`, and
/// any other bearer as `bearer_tokens` does. Each secret's answer, found or not, is kept for
/// `lifetime` and no longer, so a revocation reaches it within that.
pub struct SecretBearerIdentity<I, K> {
    bearer_tokens: I,
    tokens: K,
    lifetime: Duration,
    looked_up: Mutex<HashMap<[u8; 32], LookedUp>>,
}

/// What a secret named when it was looked up, and until when that holds.
type LookedUp = (Option<Caller>, Instant);

impl<I, K> SecretBearerIdentity<I, K> {
    pub fn new(bearer_tokens: I, tokens: K, lifetime: Duration) -> Self {
        Self {
            bearer_tokens,
            tokens,
            lifetime: lifetime.min(crate::infrastructure::decision_cache::LONGEST_LIFETIME),
            looked_up: Mutex::new(HashMap::new()),
        }
    }
}

impl<I: Identity, K: Tokens> SecretBearerIdentity<I, K> {
    async fn caller_of(&self, secret: &TokenSecret) -> Result<Option<Caller>, IdentityError> {
        let hash = secret.hash();
        let now = Instant::now();
        let kept = self
            .looked_up
            .lock()
            .expect("no lookup panics holding the cache")
            .get(&hash.0)
            .filter(|(_, expires)| now < *expires)
            .map(|(caller, _)| caller.clone());
        if let Some(caller) = kept {
            return Ok(caller);
        }
        let caller = self
            .tokens
            .live_by_secret(&hash)
            .await
            .map_err(|error| IdentityError::Unavailable(Box::new(error)))?
            .map(caller_through);
        let mut looked_up = self
            .looked_up
            .lock()
            .expect("no lookup panics holding the cache");
        looked_up.retain(|_, (_, expires)| now < *expires);
        looked_up.insert(hash.0, (caller.clone(), now + self.lifetime));
        Ok(caller)
    }
}

impl<I: Identity, K: Tokens> Identity for SecretBearerIdentity<I, K> {
    async fn resolve(&self, bearer: &str) -> Result<Option<Caller>, IdentityError> {
        match TokenSecret::from_text(bearer) {
            Some(secret) => self.caller_of(&secret).await,
            None => self.bearer_tokens.resolve(bearer).await,
        }
    }
}

/// Basic credentials checked as the registry's token endpoint checks them: the name and a Vauban
/// token through the same exchange, throttled alike.
pub struct TokenBasicCredentials<K, T> {
    tokens: K,
    throttle: T,
}

impl<K, T> TokenBasicCredentials<K, T> {
    pub fn new(tokens: K, throttle: T) -> Self {
        Self { tokens, throttle }
    }
}

impl<K: Tokens, T: SignInThrottle> BasicCredentials for TokenBasicCredentials<K, T> {
    async fn sign_in(
        &self,
        name: &str,
        token: &str,
        address: std::net::IpAddr,
    ) -> Result<BasicSignIn, IdentityError> {
        let attempt = ExchangeAttempt {
            name,
            secret: token,
            address,
        };
        match exchange_token(&self.tokens, &self.throttle, attempt).await {
            Ok(live) => Ok(BasicSignIn::Caller(caller_through(live))),
            Err(ExchangeError::Refused) => Ok(BasicSignIn::Refused),
            Err(ExchangeError::Throttled(wait)) => Ok(BasicSignIn::Throttled(wait)),
            Err(ExchangeError::Store(error)) => Err(IdentityError::Unavailable(Box::new(error))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tokens of which none is live.
    struct NoneLive;

    impl Tokens for NoneLive {
        async fn mint(
            &self,
            _: &crate::domain::TokenTerms,
            _: &crate::domain::TokenHash,
        ) -> Result<Option<crate::application::HeldToken>, crate::application::IdentityStoreError>
        {
            Ok(None)
        }

        async fn owned_by(
            &self,
            _: PrincipalId,
        ) -> Result<Vec<crate::application::HeldToken>, crate::application::IdentityStoreError>
        {
            Ok(Vec::new())
        }

        async fn revoke(
            &self,
            _: PrincipalId,
            _: uuid::Uuid,
        ) -> Result<bool, crate::application::IdentityStoreError> {
            Ok(false)
        }

        async fn live_by_secret(
            &self,
            _: &crate::domain::TokenHash,
        ) -> Result<Option<LiveToken>, crate::application::IdentityStoreError> {
            Ok(None)
        }

        async fn live(
            &self,
            _: uuid::Uuid,
        ) -> Result<Option<LiveToken>, crate::application::IdentityStoreError> {
            Ok(None)
        }
    }

    /// A bearer-token identity that names nobody.
    struct NamesNobody;

    impl Identity for NamesNobody {
        async fn resolve(&self, _: &str) -> Result<Option<Caller>, IdentityError> {
            Ok(None)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn holds_a_looked_up_secret_no_longer_than_its_lifetime() {
        let identity = SecretBearerIdentity::new(NamesNobody, NoneLive, Duration::from_secs(1));
        identity
            .resolve(&TokenSecret::generate().to_text())
            .await
            .unwrap();

        tokio::time::advance(Duration::from_secs(2)).await;
        identity
            .resolve(&TokenSecret::generate().to_text())
            .await
            .unwrap();

        assert_eq!(identity.looked_up.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_keyring_takes_standard_and_url_safe_base64() {
        let standard = format!("a={}", STANDARD.encode([7_u8; 32]));
        let url_safe = format!("b={}", URL_SAFE_NO_PAD.encode([7_u8; 32]));
        assert!(standard.parse::<SigningKeys>().is_ok());
        assert!(url_safe.parse::<SigningKeys>().is_ok());
    }

    #[test]
    fn a_keyring_refuses_a_short_key_and_an_empty_list() {
        let short = format!("a={}", STANDARD.encode([7_u8; 16]));
        assert_eq!(
            short.parse::<SigningKeys>().err(),
            Some(InvalidSigningKeys::Key("a".to_owned()))
        );
        assert_eq!(
            "".parse::<SigningKeys>().err(),
            Some(InvalidSigningKeys::Shape)
        );
    }

    #[test]
    fn a_keyring_never_shows_its_keys() {
        let keys: SigningKeys = format!("a={}", URL_SAFE_NO_PAD.encode([7_u8; 32]))
            .parse()
            .unwrap();
        assert!(!format!("{keys:?}").contains(&URL_SAFE_NO_PAD.encode([7_u8; 32])));
    }

    #[test]
    fn a_token_claiming_another_algorithm_is_never_verified() {
        let keys: SigningKeys = format!("a={}", URL_SAFE_NO_PAD.encode([7_u8; 32]))
            .parse()
            .unwrap();
        let header = encoded(&serde_json::json!({ "alg": "none", "typ": "JWT", "kid": "a" }));
        let claims = encoded(&serde_json::json!({
            "iss": ISSUER, "sub": uuid::Uuid::now_v7(), "iat": 0, "exp": u64::MAX
        }));
        assert!(keys.verify(&format!("{header}.{claims}.")).is_none());
    }

    #[test]
    fn an_expired_token_is_never_verified() {
        let keys: SigningKeys = format!("a={}", URL_SAFE_NO_PAD.encode([7_u8; 32]))
            .parse()
            .unwrap();
        let header = encoded(&serde_json::json!({ "alg": "HS256", "typ": "JWT", "kid": "a" }));
        let claims = encoded(&serde_json::json!({
            "iss": ISSUER, "sub": uuid::Uuid::now_v7(), "iat": 0, "exp": 1
        }));
        let signed = format!("{header}.{claims}");
        let mut signature = mac(&[7_u8; 32]);
        signature.update(signed.as_bytes());
        let bearer = format!(
            "{signed}.{}",
            URL_SAFE_NO_PAD.encode(signature.finalize().into_bytes())
        );
        assert!(keys.verify(&bearer).is_none());
    }
}
