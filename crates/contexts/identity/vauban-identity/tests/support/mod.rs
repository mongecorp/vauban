//! A software passkey: an ES256 key behind a WebAuthn authenticator whose counter and user
//! verification the specifications control.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_cbor_2::Value as Cbor;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const ATTESTED_CREDENTIAL: u8 = 0x40;

pub struct SoftPasskey {
    key: SigningKey,
    credential_id: Vec<u8>,
    counter: u32,
    step: u32,
    verifies_user: bool,
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the operating system provides randomness");
    bytes
}

fn text(value: &Value) -> String {
    value.as_str().expect("a string in the options").to_owned()
}

impl SoftPasskey {
    pub fn counting() -> Self {
        Self {
            key: SigningKey::from_slice(&random::<32>()).expect("32 random bytes are a key"),
            credential_id: random::<16>().to_vec(),
            counter: 0,
            step: 1,
            verifies_user: true,
        }
    }

    /// An authenticator that reports a counter of 0 every time, as many passkeys do.
    pub fn never_counting() -> Self {
        Self {
            step: 0,
            ..Self::counting()
        }
    }

    /// Sets the counter back, so the next assertion reports `counter` plus one step.
    pub fn rewind_to(&mut self, counter: u32) {
        self.counter = counter;
    }

    pub fn stop_verifying_its_user(&mut self) {
        self.verifies_user = false;
    }

    pub fn not_verifying_its_user() -> Self {
        Self {
            verifies_user: false,
            ..Self::counting()
        }
    }

    pub fn credential_id_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.credential_id)
    }

    fn flags(&self) -> u8 {
        if self.verifies_user {
            USER_PRESENT | USER_VERIFIED
        } else {
            USER_PRESENT
        }
    }

    fn client_data(kind: &str, challenge: &Value, origin: &str) -> Vec<u8> {
        json!({ "type": kind, "challenge": text(challenge), "origin": origin, "crossOrigin": false })
            .to_string()
            .into_bytes()
    }

    fn public_key(&self) -> Vec<u8> {
        let point = self.key.verifying_key().to_sec1_point(false);
        let coordinate = |bytes: Option<&_>| -> Cbor {
            let bytes: &[u8] = AsRef::<[u8]>::as_ref(bytes.expect("an uncompressed point"));
            Cbor::Bytes(bytes.to_vec())
        };
        let key = BTreeMap::from([
            (Cbor::Integer(1), Cbor::Integer(2)),
            (Cbor::Integer(3), Cbor::Integer(-7)),
            (Cbor::Integer(-1), Cbor::Integer(1)),
            (Cbor::Integer(-2), coordinate(point.x())),
            (Cbor::Integer(-3), coordinate(point.y())),
        ]);
        serde_cbor_2::to_vec(&Cbor::Map(key)).expect("a COSE key encodes")
    }

    /// Answers a registration's options, as a browser would post them, from `origin`.
    pub fn register(&self, options: &Value, origin: &str) -> Value {
        let options = &options["publicKey"];
        let rp_id = text(&options["rp"]["id"]);
        let mut authenticator_data = Sha256::digest(rp_id.as_bytes()).to_vec();
        authenticator_data.push(self.flags() | ATTESTED_CREDENTIAL);
        authenticator_data.extend(self.counter.to_be_bytes());
        authenticator_data.extend([0; 16]);
        let length = u16::try_from(self.credential_id.len()).expect("a short credential id");
        authenticator_data.extend(length.to_be_bytes());
        authenticator_data.extend(&self.credential_id);
        authenticator_data.extend(self.public_key());
        let attestation = BTreeMap::from([
            (Cbor::Text("fmt".to_owned()), Cbor::Text("none".to_owned())),
            (Cbor::Text("attStmt".to_owned()), Cbor::Map(BTreeMap::new())),
            (
                Cbor::Text("authData".to_owned()),
                Cbor::Bytes(authenticator_data),
            ),
        ]);
        let attestation =
            serde_cbor_2::to_vec(&Cbor::Map(attestation)).expect("an attestation encodes");
        let client_data = Self::client_data("webauthn.create", &options["challenge"], origin);
        json!({
            "id": self.credential_id_text(),
            "rawId": self.credential_id_text(),
            "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
            },
        })
    }

    /// Answers an authentication's options, as a browser would post them, from `origin`; the
    /// counter steps first.
    pub fn assert(&mut self, options: &Value, origin: &str) -> Value {
        let options = &options["publicKey"];
        self.counter += self.step;
        let rp_id = text(&options["rpId"]);
        let mut authenticator_data = Sha256::digest(rp_id.as_bytes()).to_vec();
        authenticator_data.push(self.flags());
        authenticator_data.extend(self.counter.to_be_bytes());
        let client_data = Self::client_data("webauthn.get", &options["challenge"], origin);
        let mut signed = authenticator_data.clone();
        signed.extend(Sha256::digest(&client_data));
        let signature: Signature = self.key.sign(&signed);
        json!({
            "id": self.credential_id_text(),
            "rawId": self.credential_id_text(),
            "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(authenticator_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "signature": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
                "userHandle": null,
            },
        })
    }
}
