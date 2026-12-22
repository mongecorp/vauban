//! Who a keyless signing certificate names as its signer: one identity, and the issuer that
//! vouched for it.

use x509_cert::Certificate;
use x509_cert::der::Decode as _;
use x509_cert::der::asn1::Utf8StringRef;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

use crate::domain::{SignatureRefusal, Signer};

const OIDC_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
const OIDC_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";

pub(super) fn signer_named(certificate: &Certificate) -> Result<Signer, SignatureRefusal> {
    match (only_identity(certificate), only_issuer(certificate)) {
        (Some(identity), Some(issuer)) => Ok(Signer { identity, issuer }),
        _ => Err(SignatureRefusal::AmbiguousSigner),
    }
}

/// The one email or URI the certificate names, and nothing beside it.
fn only_identity(certificate: &Certificate) -> Option<String> {
    let (_, names) = certificate
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .ok()??;
    let identity = match names.0.as_slice() {
        [GeneralName::Rfc822Name(email)] => email.to_string(),
        [GeneralName::UniformResourceIdentifier(uri)] => uri.to_string(),
        _ => return None,
    };
    (!identity.is_empty()).then_some(identity)
}

/// The issuer every OIDC issuer extension of the certificate agrees on.
fn only_issuer(certificate: &Certificate) -> Option<String> {
    let extensions = certificate.tbs_certificate().extensions()?;
    let mut issuers = extensions.iter().filter_map(|extension| {
        let value = extension.extn_value.as_bytes();
        match extension.extn_id.to_string().as_str() {
            OIDC_ISSUER_V1 => Some(String::from_utf8(value.to_vec()).ok()),
            OIDC_ISSUER_V2 => Some(
                Utf8StringRef::from_der(value)
                    .ok()
                    .map(|text| text.to_string()),
            ),
            _ => None,
        }
    });
    let issuer = issuers.next()??;
    (!issuer.is_empty() && issuers.all(|other| other.as_ref() == Some(&issuer))).then_some(issuer)
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, CustomExtension, KeyPair, SanType, string::Ia5String};

    use super::*;

    const ISSUER_V1: &[u64] = &[1, 3, 6, 1, 4, 1, 57264, 1, 1];
    const ISSUER_V2: &[u64] = &[1, 3, 6, 1, 4, 1, 57264, 1, 8];
    const GOOGLE: &str = "https://accounts.google.com";
    const GITHUB_ACTIONS: &str = "https://token.actions.githubusercontent.com";

    fn email(address: &str) -> SanType {
        SanType::Rfc822Name(Ia5String::try_from(address).expect("an ASCII address"))
    }

    fn uri(address: &str) -> SanType {
        SanType::URI(Ia5String::try_from(address).expect("an ASCII URI"))
    }

    fn host(name: &str) -> SanType {
        SanType::DnsName(Ia5String::try_from(name).expect("an ASCII host name"))
    }

    /// The issuer as Fulcio first recorded it: its bytes, unencoded.
    fn issuer_v1(issuer: &str) -> CustomExtension {
        CustomExtension::from_oid_content(ISSUER_V1, issuer.as_bytes().to_vec())
    }

    /// The issuer as Fulcio records it now: a DER UTF8String.
    fn issuer_v2(issuer: &str) -> CustomExtension {
        let mut der = vec![0x0c, u8::try_from(issuer.len()).expect("a short issuer")];
        der.extend_from_slice(issuer.as_bytes());
        CustomExtension::from_oid_content(ISSUER_V2, der)
    }

    fn certificate(names: Vec<SanType>, issuers: Vec<CustomExtension>) -> Certificate {
        let mut params = CertificateParams::default();
        params.subject_alt_names = names;
        params.custom_extensions = issuers;
        let key = KeyPair::generate().expect("a key pair");
        let certificate = params.self_signed(&key).expect("a certificate");
        Certificate::from_der(certificate.der()).expect("a DER certificate")
    }

    #[test]
    fn names_the_signer_by_its_email_and_the_issuer_that_vouched() {
        let certificate = certificate(
            vec![email("release@example.com")],
            vec![issuer_v1(GOOGLE), issuer_v2(GOOGLE)],
        );

        assert_eq!(
            signer_named(&certificate),
            Ok(Signer {
                identity: "release@example.com".to_owned(),
                issuer: GOOGLE.to_owned(),
            })
        );
    }

    #[test]
    fn names_a_workflow_signer_by_its_uri() {
        let workflow =
            "https://github.com/example/app/.github/workflows/release.yml@refs/heads/main";
        let certificate = certificate(vec![uri(workflow)], vec![issuer_v2(GITHUB_ACTIONS)]);

        assert_eq!(
            signer_named(&certificate),
            Ok(Signer {
                identity: workflow.to_owned(),
                issuer: GITHUB_ACTIONS.to_owned(),
            })
        );
    }

    #[test]
    fn refuses_a_certificate_naming_two_identities() {
        let certificate = certificate(
            vec![email("release@example.com"), email("someone@example.com")],
            vec![issuer_v2(GOOGLE)],
        );

        assert_eq!(
            signer_named(&certificate),
            Err(SignatureRefusal::AmbiguousSigner)
        );
    }

    #[test]
    fn refuses_a_certificate_naming_no_identity_a_signer_can_have() {
        let certificate = certificate(vec![host("example.com")], vec![issuer_v2(GOOGLE)]);

        assert_eq!(
            signer_named(&certificate),
            Err(SignatureRefusal::AmbiguousSigner)
        );
    }

    #[test]
    fn refuses_a_certificate_whose_two_issuers_differ() {
        let certificate = certificate(
            vec![email("release@example.com")],
            vec![issuer_v1(GITHUB_ACTIONS), issuer_v2(GOOGLE)],
        );

        assert_eq!(
            signer_named(&certificate),
            Err(SignatureRefusal::AmbiguousSigner)
        );
    }

    #[test]
    fn refuses_a_certificate_naming_no_issuer() {
        let certificate = certificate(vec![email("release@example.com")], vec![]);

        assert_eq!(
            signer_named(&certificate),
            Err(SignatureRefusal::AmbiguousSigner)
        );
    }

    #[test]
    fn refuses_a_certificate_naming_an_empty_issuer() {
        let certificate = certificate(vec![email("release@example.com")], vec![issuer_v2("")]);

        assert_eq!(
            signer_named(&certificate),
            Err(SignatureRefusal::AmbiguousSigner)
        );
    }
}
