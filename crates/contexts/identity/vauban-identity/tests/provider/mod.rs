//! An OpenID provider in process: discovery, keys and a token endpoint, with the keys, the
//! algorithm and the claims of the ID token it issues under the test's control.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{KeyInit, Mac};
use p256::ecdsa::signature::Signer;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::SignatureEncoding;
use rsa::traits::PublicKeyParts;
use rsa::{Generate, PrivateKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub const CLIENT_ID: &str = "vauban";
pub const CLIENT_SECRET: &str = "a client secret the provider shares with vauban";

/// How the next ID token is signed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Signing {
    Rs256,
    Es256,
    /// `alg: none`, and no signature.
    Unsigned,
    /// HS256 under the client secret, as a provider may for a confidential client.
    Hs256,
    /// RS256 under a key the provider never published.
    UnpublishedKey,
    /// RS256 under the key the provider rotated in, named by a `kid` it published since.
    RotatedKey,
    /// RS256 under a key it never published, which the header says to fetch from elsewhere.
    KeyNamedByJku,
}

/// An authorisation the provider granted, as the browser's redirect asked for it.
#[derive(Clone)]
pub struct Granted {
    pub redirect_uri: String,
    pub nonce: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
}

/// A code exchange as the provider received it.
#[derive(Clone, Debug)]
pub struct Exchange {
    pub redirect_uri: String,
    pub code_verifier: Option<String>,
}

struct Issued {
    signing: Signing,
    claims: Map<String, Value>,
    removed: Vec<String>,
    advertised: Vec<&'static str>,
    granted: HashMap<String, Granted>,
    exchanges: Vec<Exchange>,
    tokens: Vec<String>,
    key_fetches: usize,
    has_rotated: bool,
}

#[derive(Clone)]
pub struct FakeProvider {
    pub issuer: String,
    issued: Arc<Mutex<Issued>>,
}

fn rsa_key(index: usize) -> &'static PrivateKey {
    static KEYS: OnceLock<[PrivateKey; 2]> = OnceLock::new();
    let keys = KEYS.get_or_init(|| [PrivateKey::generate(), PrivateKey::generate()]);
    &keys[index]
}

fn ec_key() -> &'static p256::ecdsa::SigningKey {
    static KEY: OnceLock<p256::ecdsa::SigningKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).expect("the operating system provides randomness");
        p256::ecdsa::SigningKey::from_slice(&bytes).expect("32 random bytes are a key")
    })
}

fn now() -> i64 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    i64::try_from(seconds).expect("a time in range")
}

fn encode(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

fn jwks(has_rotated: bool) -> Value {
    let rsa = rsa_key(0).to_public_key();
    let point = ec_key().verifying_key().to_sec1_point(false);
    let coordinate = |bytes: Option<&_>| -> String {
        let bytes: &[u8] = AsRef::<[u8]>::as_ref(bytes.expect("an uncompressed point"));
        URL_SAFE_NO_PAD.encode(bytes)
    };
    let mut keys = json!({ "keys": [
        { "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa",
          "n": URL_SAFE_NO_PAD.encode(rsa.n_bytes()),
          "e": URL_SAFE_NO_PAD.encode(rsa.e_bytes()) },
        { "kty": "EC", "use": "sig", "alg": "ES256", "kid": "ec", "crv": "P-256",
          "x": coordinate(point.x()), "y": coordinate(point.y()) },
    ]});
    if has_rotated {
        let rotated = rsa_key(1).to_public_key();
        keys["keys"].as_array_mut().expect("a key list").push(json!(
            { "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa-rotated",
              "n": URL_SAFE_NO_PAD.encode(rotated.n_bytes()),
              "e": URL_SAFE_NO_PAD.encode(rotated.e_bytes()) }
        ));
    }
    keys
}

fn sign(signing: Signing, claims: &Value) -> String {
    let (alg, kid) = match signing {
        Signing::Rs256 | Signing::UnpublishedKey => ("RS256", Some("rsa")),
        Signing::RotatedKey => ("RS256", Some("rsa-rotated")),
        Signing::KeyNamedByJku => ("RS256", Some("elsewhere")),
        Signing::Es256 => ("ES256", Some("ec")),
        Signing::Unsigned => ("none", None),
        Signing::Hs256 => ("HS256", None),
    };
    let mut header = json!({ "alg": alg, "typ": "JWT" });
    if let Some(kid) = kid {
        header["kid"] = json!(kid);
    }
    if signing == Signing::KeyNamedByJku {
        header["jku"] = json!("https://attacker.example/keys");
    }
    let input = format!("{}.{}", encode(&header), encode(claims));
    let signature = match signing {
        Signing::Rs256 => rsa_signature(0, &input),
        Signing::UnpublishedKey | Signing::RotatedKey | Signing::KeyNamedByJku => {
            rsa_signature(1, &input)
        }
        Signing::Es256 => {
            let signature: p256::ecdsa::Signature = ec_key().sign(input.as_bytes());
            signature.to_bytes().to_vec()
        }
        Signing::Unsigned => Vec::new(),
        Signing::Hs256 => {
            let mut mac = hmac::Hmac::<Sha256>::new_from_slice(CLIENT_SECRET.as_bytes())
                .expect("HMAC takes a key of any length");
            mac.update(input.as_bytes());
            mac.finalize().into_bytes().to_vec()
        }
    };
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn rsa_signature(index: usize, input: &str) -> Vec<u8> {
    let key = RsaSigningKey::<Sha256>::new(rsa_key(index).clone());
    key.sign(input.as_bytes()).to_vec()
}

impl FakeProvider {
    fn idle() -> Self {
        Self {
            issuer: String::new(),
            issued: Arc::new(Mutex::new(Issued {
                signing: Signing::Rs256,
                claims: Map::new(),
                removed: Vec::new(),
                advertised: vec!["RS256", "ES256"],
                granted: HashMap::new(),
                exchanges: Vec::new(),
                tokens: Vec::new(),
                key_fetches: 0,
                has_rotated: false,
            })),
        }
    }

    /// Serves the provider on a port of its own, under an issuer no earlier run has used.
    pub async fn start() -> Self {
        tokio::task::spawn_blocking(|| (rsa_key(0), ec_key()))
            .await
            .expect("the keys generate before the provider answers");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a local port");
        let realm = format!("/realm-{}", uuid::Uuid::now_v7().simple());
        let address = listener.local_addr().expect("a bound port");
        let issuer = format!("http://{address}{realm}");
        let provider = Self {
            issuer,
            ..Self::idle()
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/keys", get(keys))
            .route("/token", post(token))
            .with_state(provider.clone());
        let app = Router::new().nest(&realm, app);
        tokio::spawn(async move { axum::serve(listener, app).await });
        provider
    }

    /// A provider nobody answers for.
    pub fn unreachable() -> Self {
        Self {
            issuer: "http://127.0.0.1:9".to_owned(),
            ..Self::idle()
        }
    }

    /// Publishes a new key beside the old ones, and signs with it from now on.
    pub fn rotate_key(&self) {
        let mut issued = self.issued.lock().unwrap();
        issued.has_rotated = true;
        issued.signing = Signing::RotatedKey;
    }

    /// How many times anyone fetched the provider's keys.
    pub fn key_fetches(&self) -> usize {
        self.issued.lock().unwrap().key_fetches
    }

    pub fn sign_with(&self, signing: Signing) {
        self.issued.lock().unwrap().signing = signing;
    }

    /// Sets a claim of every ID token from now on, over what the provider would say.
    pub fn claim(&self, name: &str, value: Value) {
        self.issued
            .lock()
            .unwrap()
            .claims
            .insert(name.to_owned(), value);
    }

    /// Leaves a claim out of every ID token from now on.
    pub fn omit(&self, name: &str) {
        self.issued.lock().unwrap().removed.push(name.to_owned());
    }

    pub fn advertise_algorithms(&self, algorithms: Vec<&'static str>) {
        self.issued.lock().unwrap().advertised = algorithms;
    }

    /// The person signs in at the authorisation URL: answers the code the browser brings back.
    pub fn grant(&self, authorisation_url: &str) -> (String, Granted) {
        let query = authorisation_url
            .split_once('?')
            .expect("an authorisation URL has a query")
            .1;
        let parameters: HashMap<String, String> =
            serde_urlencoded::from_str(query).expect("a well-formed query");
        let granted = Granted {
            redirect_uri: parameters["redirect_uri"].clone(),
            nonce: parameters["nonce"].clone(),
            code_challenge: parameters["code_challenge"].clone(),
            code_challenge_method: parameters["code_challenge_method"].clone(),
        };
        let code = format!("code-{}", uuid::Uuid::now_v7().simple());
        self.issued
            .lock()
            .unwrap()
            .granted
            .insert(code.clone(), granted.clone());
        (code, granted)
    }

    pub fn exchanges(&self) -> Vec<Exchange> {
        self.issued.lock().unwrap().exchanges.clone()
    }

    /// Every token the provider handed out: access and ID tokens.
    pub fn tokens(&self) -> Vec<String> {
        self.issued.lock().unwrap().tokens.clone()
    }
}

async fn keys(State(provider): State<FakeProvider>) -> Json<Value> {
    let mut issued = provider.issued.lock().unwrap();
    issued.key_fetches += 1;
    Json(jwks(issued.has_rotated))
}

async fn discovery(State(provider): State<FakeProvider>) -> Json<Value> {
    let issuer = &provider.issuer;
    let advertised = provider.issued.lock().unwrap().advertised.clone();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/keys"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": advertised,
    }))
}

async fn token(
    State(provider): State<FakeProvider>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let mut issued = provider.issued.lock().unwrap();
    let exchange = Exchange {
        redirect_uri: form.get("redirect_uri").cloned().unwrap_or_default(),
        code_verifier: form.get("code_verifier").cloned(),
    };
    issued.exchanges.push(exchange.clone());
    let Some(granted) = form
        .get("code")
        .and_then(|code| issued.granted.remove(code))
    else {
        return invalid_grant();
    };
    let challenge = exchange
        .code_verifier
        .as_deref()
        .map(|verifier| URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())));
    if exchange.redirect_uri != granted.redirect_uri
        || challenge.as_deref() != Some(granted.code_challenge.as_str())
    {
        return invalid_grant();
    }
    let mut claims = json!({
        "iss": provider.issuer,
        "sub": "248289761001",
        "aud": CLIENT_ID,
        "exp": now() + 300,
        "iat": now(),
        "nonce": granted.nonce,
        "preferred_username": "alex",
        "amr": ["pwd"],
    });
    let object = claims.as_object_mut().expect("claims are an object");
    object.extend(issued.claims.clone());
    for name in &issued.removed {
        object.remove(name);
    }
    let id_token = sign(issued.signing, &claims);
    let access_token = format!("access-{}", uuid::Uuid::now_v7().simple());
    issued
        .tokens
        .extend([id_token.clone(), access_token.clone()]);
    Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token,
    }))
    .into_response()
}

fn invalid_grant() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": "invalid_grant" })),
    )
        .into_response()
}
