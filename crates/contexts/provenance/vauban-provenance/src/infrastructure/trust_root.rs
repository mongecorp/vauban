//! What signatures are checked against: certificate authorities and logs, each with the time it was
//! in force, so one since retired still vouches for what it saw in its time.

use sha2::{Digest as _, Sha256};
use sigstore::bundle::verify::Verifier;
use sigstore::crypto::CosignVerificationKey;
use sigstore::errors::SigstoreError;
use sigstore::trust::ManualTrustRoot;
use sigstore_protobuf_specs::dev::sigstore::common::v1::TimeRange;
use sigstore_protobuf_specs::dev::sigstore::trustroot::v1::{
    CertificateAuthority, TransparencyLogInstance, TrustedRoot,
};
use vauban_storage::contract::Digest;
use x509_cert::Certificate;
use x509_cert::ext::pkix::sct::SignedCertificateTimestampList;

pub struct TrustRoot {
    /// The root's own digest, kept beside each signature checked against it.
    pub(super) digest: String,
    /// Checks against every authority, retired ones included.
    pub(super) verifier: Verifier,
    logs: Vec<Log>,
    certificate_logs: Vec<Log>,
    authorities: Vec<Authority>,
}

#[derive(Debug, thiserror::Error)]
#[error("the trusted root is unusable: {0}")]
pub struct UnusableTrustRoot(String);

impl TrustRoot {
    pub fn from_json(json: &[u8]) -> Result<Self, UnusableTrustRoot> {
        let root: TrustedRoot =
            serde_json::from_slice(json).map_err(|error| UnusableTrustRoot(error.to_string()))?;
        let logs = each_of(root.tlogs, "transparency log", Log::stated)?;
        let certificate_logs = each_of(root.ctlogs, "certificate log", Log::of_certificates)?;
        let authorities = each_of(
            root.certificate_authorities,
            "certificate authority",
            Authority::stated,
        )?;
        let verifier = verifier(&authorities, &certificate_logs)
            .map_err(|error| UnusableTrustRoot(error.to_string()))?;
        Ok(Self {
            digest: Digest::from_sha256(&Sha256::digest(json)).to_string(),
            verifier,
            logs,
            certificate_logs,
            authorities,
        })
    }

    /// Whether the root states a transparency log named `id`, in force or not.
    pub(super) fn knows_log(&self, id: &[u8]) -> bool {
        self.logs.iter().any(|log| log.id == id)
    }

    /// The key of the transparency log named `id`, if the log was in force at `instant`.
    pub(super) fn log_key_at(&self, id: &[u8], instant: i64) -> Option<&CosignVerificationKey> {
        in_force_at(&self.logs, id, instant).map(|log| &log.key)
    }

    /// Checks against the authorities in force at `instant` only.
    pub(super) fn verifier_at(&self, instant: i64) -> Result<Verifier, SigstoreError> {
        let in_force = self
            .authorities
            .iter()
            .filter(|authority| authority.in_force.holds_at(instant));
        verifier(in_force, &self.certificate_logs)
    }

    /// Whether the log that vouches for `certificate` was in force when it did.
    pub(super) fn was_certified_in_time(&self, certificate: &Certificate) -> bool {
        certified_by(certificate)
            .is_some_and(|(id, at)| in_force_at(&self.certificate_logs, &id, at).is_some())
    }
}

struct Log {
    id: Vec<u8>,
    key: CosignVerificationKey,
    key_der: Vec<u8>,
    in_force: InForce,
}

impl Log {
    fn stated(log: TransparencyLogInstance) -> Result<Self, UnusableTrustRoot> {
        let unusable =
            |reason: String| UnusableTrustRoot(format!("the log {}: {reason}", log.base_url));
        let (Some(id), Some(stated)) = (&log.log_id, &log.public_key) else {
            return Err(unusable("it states no id or no key".to_owned()));
        };
        let key_der = stated.raw_bytes.clone().unwrap_or_default();
        let key = CosignVerificationKey::try_from_der(&key_der)
            .map_err(|error| unusable(error.to_string()))?;
        Ok(Self {
            id: id.key_id.clone(),
            key,
            key_der,
            in_force: InForce::stated(stated.valid_for.as_ref()),
        })
    }

    /// A certificate log, whose key the verifier uses only on the P-256 curve.
    fn of_certificates(log: TransparencyLogInstance) -> Result<Self, UnusableTrustRoot> {
        let url = log.base_url.clone();
        let log = Self::stated(log)?;
        match log.key {
            CosignVerificationKey::ECDSA_P256_SHA256_ASN1(_) => Ok(log),
            _ => Err(UnusableTrustRoot(format!(
                "the log {url}: its key is not a P-256 one"
            ))),
        }
    }
}

struct Authority {
    certificates: Vec<Vec<u8>>,
    in_force: InForce,
}

impl Authority {
    fn stated(authority: CertificateAuthority) -> Result<Self, UnusableTrustRoot> {
        let certificates: Vec<_> = authority
            .cert_chain
            .iter()
            .flat_map(|chain| &chain.certificates)
            .map(|certificate| certificate.raw_bytes.clone())
            .collect();
        if certificates.is_empty() {
            return Err(UnusableTrustRoot(format!(
                "the authority {}: it states no certificate",
                authority.uri
            )));
        }
        Ok(Self {
            certificates,
            in_force: InForce::stated(authority.valid_for.as_ref()),
        })
    }
}

/// From when to when, both included, in milliseconds since the epoch; unbounded where unstated.
struct InForce {
    from: Option<i64>,
    until: Option<i64>,
}

impl InForce {
    fn stated(range: Option<&TimeRange>) -> Self {
        let from = range.and_then(|range| range.start.as_ref());
        let until = range.and_then(|range| range.end.as_ref());
        Self {
            from: from.map(|at| milliseconds(at.seconds, at.nanos)),
            until: until.map(|at| milliseconds(at.seconds, at.nanos)),
        }
    }

    fn holds_at(&self, instant: i64) -> bool {
        self.from.is_none_or(|from| from <= instant)
            && self.until.is_none_or(|until| instant <= until)
    }
}

pub(super) fn milliseconds(seconds: i64, nanos: i32) -> i64 {
    seconds
        .saturating_mul(1000)
        .saturating_add(i64::from(nanos / 1_000_000))
}

/// Every entry of one kind the root states, of which it must state one at least.
fn each_of<S, T>(
    stated: Vec<S>,
    kind: &str,
    read: impl Fn(S) -> Result<T, UnusableTrustRoot>,
) -> Result<Vec<T>, UnusableTrustRoot> {
    if stated.is_empty() {
        return Err(UnusableTrustRoot(format!("it names no {kind}")));
    }
    stated.into_iter().map(read).collect()
}

fn in_force_at<'a>(logs: &'a [Log], id: &[u8], instant: i64) -> Option<&'a Log> {
    logs.iter()
        .find(|log| log.id == id && log.in_force.holds_at(instant))
}

fn verifier<'a>(
    authorities: impl IntoIterator<Item = &'a Authority>,
    certificate_logs: &[Log],
) -> Result<Verifier, SigstoreError> {
    let root = ManualTrustRoot {
        fulcio_certs: authorities
            .into_iter()
            .flat_map(|authority| authority.certificates.iter().cloned())
            .map(Into::into)
            .collect(),
        ctfe_keys: certificate_logs
            .iter()
            .enumerate()
            .map(|(at, log)| (at.to_string(), log.key_der.clone()))
            .collect(),
        ..ManualTrustRoot::default()
    };
    Verifier::new(Default::default(), root)
}

/// The id of the log whose timestamp the certificate embeds, and that timestamp.
fn certified_by(certificate: &Certificate) -> Option<([u8; 32], i64)> {
    let (_, list) = certificate
        .tbs_certificate()
        .get_extension::<SignedCertificateTimestampList>()
        .ok()??;
    let [embedded] = &list.parse_timestamps().ok()?[..] else {
        return None;
    };
    let timestamp = embedded.parse_timestamp().ok()?;
    Some((
        timestamp.log_id.key_id,
        i64::try_from(timestamp.timestamp).ok()?,
    ))
}
