//! A certificate authority, a certificate log and a transparency log of the specs' own, made afresh
//! for each spec and stated in a trusted root shaped as Sigstore's is, so the specs can sign at any
//! time they choose.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PublicKeyData, SanType, SerialNumber, SigningKey, date_time_ymd,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sigstore_protobuf_specs::io::intoto::Envelope;
use vauban_provenance::domain::Signer;
use vauban_storage::contract::Digest;
use x509_cert::der::asn1::OctetString;
use x509_cert::der::{Any, Decode, Encode};

/// The first second its certificates are valid: 2025-01-01T00:00:00Z.
pub const CERTIFIED_FROM: i64 = 1_735_689_600;
/// The last second its certificates are valid: 2025-01-02T00:00:00Z.
pub const CERTIFIED_UNTIL: i64 = 1_735_776_000;

const IDENTITY: &str = "signer@specs.example";
const ISSUER: &str = "https://issuer.specs.example";
const ISSUER_V1: &[u64] = &[1, 3, 6, 1, 4, 1, 57264, 1, 1];
const EMBEDDED_TIMESTAMPS: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2];
const LOG_ORIGIN: &str = "transparency.specs.example";
const SIMPLE_SIGNING: &str = "application/vnd.dev.cosign.simplesigning.v1+json";
const IN_FORCE_SINCE: &str = "2020-01-01T00:00:00Z";
const IN_TOTO: &str = "application/vnd.in-toto+json";

pub struct OwnSigstore {
    authority: CertifiedIssuer<'static, KeyPair>,
    authority_key: Vec<u8>,
    certificate_log: KeyPair,
    transparency_log: KeyPair,
}

/// A signature over an artefact, in the Sigstore bundle that carries it.
pub struct SignedArtefact {
    pub bundle: Vec<u8>,
    pub artefact: Digest,
}

/// A signature cosign 2 stores under an image's tag: the manifest of its layer, whose config is
/// `{}`, and the payload that layer signs.
pub struct SignedUnderTag {
    pub manifest: Vec<u8>,
    pub payload: Vec<u8>,
    pub image: Digest,
}

/// What the transparency log hands back for an entry it records.
struct LogEntry {
    body: Vec<u8>,
    signed_entry_timestamp: Vec<u8>,
    integrated_time: i64,
}

impl OwnSigstore {
    pub fn new() -> Self {
        let key = p256_key();
        let authority_key = key.subject_public_key_info();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "the specs' own authority");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        Self {
            authority: CertifiedIssuer::self_signed(params, key)
                .expect("the authority certifies itself"),
            authority_key,
            certificate_log: p256_key(),
            transparency_log: p256_key(),
        }
    }

    /// As `new` makes one, its transparency log signing on another curve than its signers do.
    pub fn logging_on_p384() -> Self {
        Self {
            transparency_log: KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("a P-384 key"),
            ..Self::new()
        }
    }

    /// Who its certificates name.
    pub fn signer() -> Signer {
        Signer {
            identity: IDENTITY.to_owned(),
            issuer: ISSUER.to_owned(),
        }
    }

    /// The trusted root that states its authority and logs, as an operator would hand it over.
    pub fn trusted_root(&self) -> Vec<u8> {
        let root = json!({
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "tlogs": [log("https://transparency.specs.example", &self.transparency_log)],
            "certificateAuthorities": [{
                "subject": { "organization": "specs.example", "commonName": "the specs' own authority" },
                "uri": "https://authority.specs.example",
                "certChain": { "certificates": [{ "rawBytes": STANDARD.encode(self.authority.der()) }] },
                "validFor": { "start": IN_FORCE_SINCE },
            }],
            "ctlogs": [log("https://certificates.specs.example", &self.certificate_log)],
            "timestampAuthorities": [],
        });
        serde_json::to_vec(&root).expect("a trusted root serialises")
    }

    /// An artefact signed with a certificate valid from `CERTIFIED_FROM` to `CERTIFIED_UNTIL`, its
    /// signature recorded in the log at `logged_at`, with the log's proof of inclusion.
    pub fn signed_artefact(&self, logged_at: i64) -> SignedArtefact {
        let artefact = b"an artefact the specs sign";
        SignedArtefact {
            bundle: self.signed(artefact, logged_at),
            artefact: digest_of(artefact),
        }
    }

    /// The bundle of a signature over `artefact`, whose digest it is about, made as
    /// `signed_artefact` makes one.
    pub fn signed(&self, artefact: &[u8], logged_at: i64) -> Vec<u8> {
        let (key, certificate) = self.certified();
        let signature = key.sign(artefact).expect("the signer signs");
        let entry = self.recorded(&signature, &certificate, artefact, logged_at);
        let bundle = json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": { "rawBytes": STANDARD.encode(&certificate) },
                "tlogEntries": [{
                    "logIndex": "0",
                    "logId": { "keyId": STANDARD.encode(log_id(&self.transparency_log)) },
                    "kindVersion": { "kind": "hashedrekord", "version": "0.0.1" },
                    "integratedTime": entry.integrated_time.to_string(),
                    "inclusionPromise": { "signedEntryTimestamp": STANDARD.encode(&entry.signed_entry_timestamp) },
                    "inclusionProof": self.inclusion_proof(&entry.body),
                    "canonicalizedBody": STANDARD.encode(&entry.body),
                }],
            },
            "messageSignature": {
                "messageDigest": { "algorithm": "SHA2_256", "digest": STANDARD.encode(Sha256::digest(artefact)) },
                "signature": STANDARD.encode(&signature),
            },
        });
        serde_json::to_vec(&bundle).expect("a bundle serialises")
    }

    /// An image signed as cosign 2 signs one under its tag, with a certificate valid from
    /// `CERTIFIED_FROM` to `CERTIFIED_UNTIL`, its signature recorded in the log at `logged_at`,
    /// with the log's signed promise alone.
    pub fn signed_under_tag(&self, logged_at: i64) -> SignedUnderTag {
        self.image_signed_under_tag(digest_of(b"an image the specs sign"), logged_at)
    }

    /// `image` signed as [`Self::signed_under_tag`] signs one.
    pub fn image_signed_under_tag(&self, image: Digest, logged_at: i64) -> SignedUnderTag {
        let payload = serde_json::to_vec(&json!({
            "critical": {
                "identity": { "docker-reference": "registry.specs.example/app" },
                "image": { "docker-manifest-digest": image.to_string() },
                "type": "cosign container image signature",
            },
            "optional": null,
        }))
        .expect("a payload serialises");
        let (key, certificate) = self.certified();
        let signature = key.sign(&payload).expect("the signer signs");
        let entry = self.recorded(&signature, &certificate, &payload, logged_at);
        let promise = json!({
            "SignedEntryTimestamp": STANDARD.encode(&entry.signed_entry_timestamp),
            "Payload": {
                "body": STANDARD.encode(&entry.body),
                "integratedTime": entry.integrated_time,
                "logIndex": 0,
                "logID": hex(&log_id(&self.transparency_log)),
            },
        });
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": digest_of(b"{}").to_string(),
                "size": 2,
            },
            "layers": [{
                "mediaType": SIMPLE_SIGNING,
                "digest": digest_of(&payload).to_string(),
                "size": payload.len(),
                "annotations": {
                    "dev.cosignproject.cosign/signature": STANDARD.encode(&signature),
                    "dev.sigstore.cosign/certificate": pem(&certificate),
                    "dev.sigstore.cosign/bundle": promise.to_string(),
                },
            }],
        });
        SignedUnderTag {
            manifest: serde_json::to_vec(&manifest).expect("a manifest serialises"),
            payload,
            image,
        }
    }

    /// `statement`, an in-toto statement, signed in a DSSE envelope with a certificate valid from
    /// `CERTIFIED_FROM` to `CERTIFIED_UNTIL`, logged at `logged_at` with the log's proof of
    /// inclusion: the Sigstore bundle cosign attests with.
    pub fn attested(&self, statement: &[u8], logged_at: i64) -> Vec<u8> {
        let (key, certificate) = self.certified();
        let signature = key
            .sign(&pre_authenticated(IN_TOTO, statement))
            .expect("the signer signs");
        let envelope = json!({
            "payload": STANDARD.encode(statement),
            "payloadType": IN_TOTO,
            "signatures": [{ "sig": STANDARD.encode(&signature) }],
        });
        let as_logged: Envelope =
            serde_json::from_value(envelope.clone()).expect("a DSSE envelope");
        let envelope_bytes = serde_json::to_vec(&as_logged).expect("an envelope serialises");
        let body = json!({
            "apiVersion": "0.0.1",
            "kind": "dsse",
            "spec": {
                "envelopeHash": { "algorithm": "sha256", "value": hex(&Sha256::digest(&envelope_bytes)) },
                "payloadHash": { "algorithm": "sha256", "value": hex(&Sha256::digest(statement)) },
                "signatures": [{
                    "signature": STANDARD.encode(&signature),
                    "verifier": STANDARD.encode(pem(&certificate)),
                }],
            },
        });
        let entry = self.logged(&body, logged_at);
        let bundle = json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": { "rawBytes": STANDARD.encode(&certificate) },
                "tlogEntries": [{
                    "logIndex": "0",
                    "logId": { "keyId": STANDARD.encode(log_id(&self.transparency_log)) },
                    "kindVersion": { "kind": "dsse", "version": "0.0.1" },
                    "integratedTime": entry.integrated_time.to_string(),
                    "inclusionPromise": { "signedEntryTimestamp": STANDARD.encode(&entry.signed_entry_timestamp) },
                    "inclusionProof": self.inclusion_proof(&entry.body),
                    "canonicalizedBody": STANDARD.encode(&entry.body),
                }],
            },
            "dsseEnvelope": envelope,
        });
        serde_json::to_vec(&bundle).expect("a bundle serialises")
    }

    /// `statement`, an in-toto statement, signed in a DSSE envelope with a key of its own and
    /// logged nowhere: the Sigstore bundle `cosign attest --key` writes without a log.
    pub fn attested_with_a_key(&self, statement: &[u8]) -> Vec<u8> {
        let key = p256_key();
        let signature = key
            .sign(&pre_authenticated(IN_TOTO, statement))
            .expect("the key signs");
        let bundle = json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "publicKey": { "hint": STANDARD.encode(Sha256::digest(key.der_bytes())) },
            },
            "dsseEnvelope": {
                "payload": STANDARD.encode(statement),
                "payloadType": IN_TOTO,
                "signatures": [{ "sig": STANDARD.encode(&signature) }],
            },
        });
        serde_json::to_vec(&bundle).expect("a bundle serialises")
    }

    /// A signer's key, and the certificate the authority issued for it, its issuance timestamped by
    /// the certificate log.
    fn certified(&self) -> (KeyPair, Vec<u8>) {
        let key = p256_key();
        let mut params = CertificateParams::default();
        params.not_before = date_time_ymd(2025, 1, 1);
        params.not_after = date_time_ymd(2025, 1, 2);
        params.serial_number = Some(SerialNumber::from(1));
        params.subject_alt_names = vec![SanType::Rfc822Name(
            IDENTITY.try_into().expect("an ASCII address"),
        )];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        params.custom_extensions = vec![CustomExtension::from_oid_content(
            ISSUER_V1,
            ISSUER.as_bytes().to_vec(),
        )];
        let precertificate = params
            .signed_by(&key, &self.authority)
            .expect("the authority issues a precertificate");
        let timestamps = self.timestamped(precertificate.der());
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                EMBEDDED_TIMESTAMPS,
                timestamps,
            ));
        let certificate = params
            .signed_by(&key, &self.authority)
            .expect("the authority issues a certificate");
        (key, certificate.der().to_vec())
    }

    /// The certificate log's timestamp over a precertificate, as the list a certificate embeds.
    fn timestamped(&self, precertificate: &[u8]) -> Vec<u8> {
        let fields = Vec::<Any>::from_der(precertificate).expect("a DER certificate");
        let issued = fields[0].to_der().expect("its TBS certificate re-encodes");
        let at = u64::try_from(CERTIFIED_FROM * 1000).expect("a time after the epoch");
        let mut signed = vec![0, 0];
        signed.extend_from_slice(&at.to_be_bytes());
        signed.extend_from_slice(&[0, 1]);
        signed.extend_from_slice(&Sha256::digest(&self.authority_key));
        signed.extend_from_slice(
            &u32::try_from(issued.len())
                .expect("a small TBS")
                .to_be_bytes()[1..],
        );
        signed.extend_from_slice(&issued);
        signed.extend_from_slice(&[0, 0]);
        let signature = self
            .certificate_log
            .sign(&signed)
            .expect("the certificate log signs");
        let mut timestamp = vec![0];
        timestamp.extend_from_slice(&log_id(&self.certificate_log));
        timestamp.extend_from_slice(&at.to_be_bytes());
        timestamp.extend_from_slice(&[0, 0, 4, 3]);
        timestamp.extend_from_slice(&length_u16(signature.len()));
        timestamp.extend_from_slice(&signature);
        let mut list = length_u16(timestamp.len() + 2).to_vec();
        list.extend_from_slice(&length_u16(timestamp.len()));
        list.extend_from_slice(&timestamp);
        OctetString::new(list)
            .and_then(|list| list.to_der())
            .expect("the list encodes")
    }

    /// The entry the transparency log records for `signature` over `signed` at `logged_at`, and its
    /// signed promise to include it.
    fn recorded(
        &self,
        signature: &[u8],
        certificate: &[u8],
        signed: &[u8],
        logged_at: i64,
    ) -> LogEntry {
        let body = json!({
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": { "hash": { "algorithm": "sha256", "value": hex(&Sha256::digest(signed)) } },
                "signature": {
                    "content": STANDARD.encode(signature),
                    "publicKey": { "content": STANDARD.encode(pem(certificate)) },
                },
            },
        });
        self.logged(&body, logged_at)
    }

    /// The entry the transparency log records as `body` at `logged_at`, and its signed promise to
    /// include it.
    fn logged(&self, body: &Value, logged_at: i64) -> LogEntry {
        let body = serde_json::to_vec(body).expect("a log entry serialises");
        let promised: Value = json!({
            "body": STANDARD.encode(&body),
            "integratedTime": logged_at,
            "logIndex": 0,
            "logID": hex(&log_id(&self.transparency_log)),
        });
        let canonical = serde_json_canonicalizer::to_vec(&promised).expect("a canonical promise");
        LogEntry {
            signed_entry_timestamp: self
                .transparency_log
                .sign(&canonical)
                .expect("the transparency log signs"),
            body,
            integrated_time: logged_at,
        }
    }

    /// The proof that `body` is the one leaf of the log's tree, under a checkpoint the log signed.
    fn inclusion_proof(&self, body: &[u8]) -> Value {
        let root = Sha256::new_with_prefix([0]).chain_update(body).finalize();
        let note = format!("{LOG_ORIGIN}\n1\n{}\n", STANDARD.encode(root));
        let signature = self
            .transparency_log
            .sign(note.as_bytes())
            .expect("the transparency log signs");
        let hinted = [&log_id(&self.transparency_log)[..4], &signature].concat();
        json!({
            "logIndex": "0",
            "rootHash": STANDARD.encode(root),
            "treeSize": "1",
            "hashes": [],
            "checkpoint": { "envelope": format!("{note}\n\u{2014} {LOG_ORIGIN} {}\n", STANDARD.encode(hinted)) },
        })
    }
}

/// A SLSA v1 provenance about `subject`: `builder` built it from `source`.
pub fn slsa_provenance(subject: &Digest, builder: &str, source: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "app", "digest": { "sha256": subject.encoded() } }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://example.org/build/v1",
                "resolvedDependencies": [{ "uri": source }],
            },
            "runDetails": { "builder": { "id": builder } },
        },
    }))
    .expect("a statement serialises")
}

/// What DSSE signs: the payload's type and the payload, each with its length.
fn pre_authenticated(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut signed = format!(
        "DSSEv1 {} {payload_type} {} ",
        payload_type.len(),
        payload.len()
    )
    .into_bytes();
    signed.extend_from_slice(payload);
    signed
}

/// A P-256 key, the one curve a certificate log's key may use.
fn p256_key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("a P-256 key")
}

fn log(url: &str, key: &KeyPair) -> Value {
    json!({
        "baseUrl": url,
        "hashAlgorithm": "SHA2_256",
        "publicKey": {
            "rawBytes": STANDARD.encode(key.subject_public_key_info()),
            "keyDetails": "PKIX_ECDSA_P256_SHA_256",
            "validFor": { "start": IN_FORCE_SINCE },
        },
        "logId": { "keyId": STANDARD.encode(log_id(key)) },
    })
}

fn log_id(key: &KeyPair) -> Vec<u8> {
    Sha256::digest(key.subject_public_key_info()).to_vec()
}

fn length_u16(length: usize) -> [u8; 2] {
    u16::try_from(length).expect("a short length").to_be_bytes()
}

pub fn digest_of(bytes: &[u8]) -> Digest {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
        .parse()
        .expect("a SHA-256 in hex is a digest")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pem(der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}
