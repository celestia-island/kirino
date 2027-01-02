//! Certificate issuance on top of x509-cert's builder.
//!
//! The profile below is a PRIVATE-PKI one: SKI/AKI, BasicConstraints,
//! KeyUsage and SAN. It is not the CA/Browser Forum profile x509-cert also
//! ships (cabf), which mandates SCT/OCSP/AIA extensions a family-internal
//! hierarchy has no use for.

use std::str::FromStr;

use der::{asn1::Ia5String, Encode};
use p256::ecdsa::DerSignature;
use x509_cert::{
    builder::{Builder as _, CertificateBuilder, Profile},
    ext::{
        pkix::{
            name::GeneralName, AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages,
            SubjectAltName, SubjectKeyIdentifier,
        },
        Extension, ToExtension as _,
    },
    name::Name,
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoRef,
    time::Validity,
    Certificate, TbsCertificate,
};

use crate::key::{PublicKey, SigningKey};

/// RFC 1035 whole-name length ceiling (253 ASCII octets = 255 wire octets).
const MAX_DNS_NAME_LEN: usize = 253;

/// RFC 5280 calendar ceiling: 100 years past now is far below 9999-12-31 and
/// prevents `SystemTime` / `Validity` overflow panics on large caller spans.
const MAX_SPAN_SECS: u64 = 100 * 365 * 24 * 3600;

/// A distinguished name in RFC 4514 string form (CN=...,O=...).
#[derive(Clone, Debug)]
pub struct DistinguishedName(Name);

impl DistinguishedName {
    pub fn parse(s: &str) -> Result<Self, der::Error> {
        Ok(Self(Name::from_str(s)?))
    }
    pub fn as_name(&self) -> &Name {
        &self.0
    }
}

impl From<Name> for DistinguishedName {
    fn from(n: Name) -> Self {
        Self(n)
    }
}

/// How a certificate may be used; mirrors RFC 5280 KeyUsage bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// CA: sign other certificates (keyCertSign, cRLSign).
    Ca,
    /// TLS server / client (digitalSignature, keyEncipherment).
    Tls,
}

/// What to issue.
#[derive(Clone, Debug)]
pub struct IssueRequest {
    pub subject: DistinguishedName,
    pub subject_public_key: PublicKey,
    pub purpose: Purpose,
    /// Subject alternative names (DNS). Ignored for Purpose::Ca.
    pub sans: Vec<String>,
    /// Validity in seconds.
    pub ttl_secs: u64,
    /// Delay before the certificate becomes valid, in seconds (0 = now).
    /// Lets tests build a leaf whose own NotYetValid guard is reachable.
    pub not_before_offset_secs: u64,
    /// Serial number; the caller owns allocation (see ca::Issuer).
    pub serial: SerialNumber,
    /// Self-signed root: the issuer field equals the subject.
    pub self_signed: bool,
}

/// A certificate plus its DER bytes.
#[derive(Clone, Debug)]
pub struct Issued {
    pub cert: Certificate,
    pub der: Vec<u8>,
}

impl Issued {
    pub fn to_pem(&self) -> Result<String, der::Error> {
        use der::pem::LineEnding;
        use der::EncodePem as _;
        self.cert.to_pem(LineEnding::LF)
    }
}

/// A private-PKI profile: who signs, who is the subject, what it may do.
struct PkiProfile {
    subject: Name,
    issuer: Name,
    /// The issuer's SubjectKeyIdentifier extension, read off its certificate.
    /// AKI must carry exactly this so external CAs (RFC 7093 method 2, or any
    /// non-method-1 SKI) chain correctly; the SPKI hash is only a fallback for
    /// an issuer that has no SKI at all.
    issuer_ski: Option<der::asn1::OctetString>,
    purpose: Purpose,
    sans: Vec<String>,
}

impl Profile for PkiProfile {
    fn get_subject(&self) -> Name {
        self.subject.clone()
    }
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }
    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, x509_cert::builder::Error> {
        let mut exts: Vec<Extension> = Vec::new();
        let ski = SubjectKeyIdentifier::try_from(spk)?;
        exts.push(SubjectKeyIdentifier(ski.0.clone()).to_extension(tbs.subject(), &exts)?);
        // Prefer the issuer's actual SKI extension; fall back to hashing its
        // SPKI only when the issuer carries none.
        let aki_kid = match &self.issuer_ski {
            Some(ski) => Some(ski.clone()),
            None => Some(SubjectKeyIdentifier::try_from(issuer_spk)?.0.clone()),
        };
        exts.push(
            AuthorityKeyIdentifier {
                key_identifier: aki_kid,
                ..Default::default()
            }
            .to_extension(tbs.subject(), &exts)?,
        );
        let (ca, usage) = match self.purpose {
            Purpose::Ca => (true, KeyUsages::KeyCertSign | KeyUsages::CRLSign),
            Purpose::Tls => (
                false,
                KeyUsages::DigitalSignature | KeyUsages::KeyEncipherment,
            ),
        };
        exts.push(
            BasicConstraints {
                ca,
                path_len_constraint: None,
            }
            .to_extension(tbs.subject(), &exts)?,
        );
        exts.push(KeyUsage(usage).to_extension(tbs.subject(), &exts)?);
        if self.purpose == Purpose::Tls && !self.sans.is_empty() {
            let names = self
                .sans
                .iter()
                .map(|n| Ok::<_, der::Error>(GeneralName::DnsName(Ia5String::new(n)?)))
                .collect::<der::Result<Vec<_>>>()?;
            exts.push(SubjectAltName(names).to_extension(tbs.subject(), &exts)?);
        }
        Ok(exts)
    }
}

/// Validate one DNS Subject Alternative Name (plain LDH or a single leftmost
/// wildcard label per RFC 6125 §6.4.3).
///
/// When `allow_wildcard` is `false` (CA certificates), any `*` is rejected.
/// When `allow_wildcard` is `true` (TLS certificates), a leading `*.` is
/// accepted only when followed by at least two valid non-wildcard labels
/// (refusing single-label wildcards such as `*.internal` or `*.a` that would
/// match an entire TLD or flat internal namespace).
fn validate_dns_san(san: &str, allow_wildcard: bool) -> bool {
    if san.len() > MAX_DNS_NAME_LEN {
        return false;
    }
    let dns = if let Some(rest) = san.strip_prefix("*.") {
        if !allow_wildcard {
            return false;
        }
        rest
    } else {
        san
    };
    let ok_chars = dns
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-');
    if !ok_chars {
        return false;
    }
    let labels: Vec<&str> = dns.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
    })
}

/// Issue a certificate signed by signer.
///
/// issuer_dn is the signer's subject and issuer_ski is the signer's
/// SubjectKeyIdentifier extension (None when it has none): the leaf's AKI
/// carries that value verbatim so chain builders can find the issuer.
pub fn issue(
    signer: &SigningKey,
    issuer_dn: &DistinguishedName,
    issuer_ski: Option<der::asn1::OctetString>,
    req: &IssueRequest,
) -> Result<Issued, Error> {
    // Validate every SAN entry even for CA requests so bad input fails loudly
    // instead of being silently dropped. CA certificates forbid wildcards;
    // TLS certificates allow a single leading wildcard over >= 2 labels.
    let allow_wildcard = req.purpose == Purpose::Tls;
    for san in &req.sans {
        if !validate_dns_san(san, allow_wildcard) {
            return Err(Error::BadSan(san.clone()));
        }
    }

    let spki = spki::SubjectPublicKeyInfoOwned::from_key(&req.subject_public_key)?;
    // Both the offset and the TTL are caller-supplied u64s; a value near
    // u64::MAX overflows SystemTime, which panics rather than returning.
    // Checked arithmetic turns that into an error (round-7 review: the CLI
    // ceiling alone left this library path able to panic).
    // `Validity::from_now` panics (it does not return) when SystemTime + the
    // duration overflows, so the span has to be checked before it is called.
    if req.ttl_secs > MAX_SPAN_SECS || req.not_before_offset_secs > MAX_SPAN_SECS {
        return Err(Error::SpanOverflow);
    }
    let validity = if req.not_before_offset_secs == 0 {
        Validity::from_now(std::time::Duration::from_secs(req.ttl_secs))
            .map_err(|_| Error::SpanOverflow)?
    } else {
        let start = std::time::SystemTime::now()
            .checked_add(std::time::Duration::from_secs(req.not_before_offset_secs))
            .ok_or(Error::SpanOverflow)?;
        let end = start
            .checked_add(std::time::Duration::from_secs(req.ttl_secs))
            .ok_or(Error::SpanOverflow)?;
        Validity::new(start.try_into()?, end.try_into()?)
    };
    let issuer = if req.self_signed {
        req.subject.as_name().clone()
    } else {
        issuer_dn.as_name().clone()
    };
    let profile = PkiProfile {
        subject: req.subject.as_name().clone(),
        issuer,
        issuer_ski: if req.self_signed { None } else { issuer_ski },
        purpose: req.purpose,
        sans: if req.purpose == Purpose::Tls {
            req.sans.clone()
        } else {
            Vec::new()
        },
    };
    let cert = CertificateBuilder::new(profile, req.serial.clone(), validity, spki)?
        .build::<_, DerSignature>(signer)?;
    let der = cert.to_der()?;
    Ok(Issued { cert, der })
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Der(#[from] der::Error),
    #[error(transparent)]
    Spki(#[from] spki::Error),
    #[error(transparent)]
    Builder(#[from] x509_cert::builder::Error),
    #[error(transparent)]
    Signature(#[from] signature::Error),
    #[error("subject alternative name {0:?} is empty, over 253 octets, or not a valid DNS name (LDH, non-empty labels)")]
    BadSan(String),
    #[error("the validity offset and TTL do not fit in a calendar date")]
    SpanOverflow,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyType;

    /// MUT:pki-san-single-label-and-wildcard — single-label names and
    /// single-label wildcards must be rejected, multi-label wildcards accepted
    /// for TLS only, and bare labels rejected.
    #[test]
    fn dns_san_validation_enforces_wildcard_depth_and_label_count() {
        assert!(validate_dns_san("node-1.internal", true));
        assert!(validate_dns_san("*.svc.example.com", true));
        assert!(validate_dns_san("*.a.b", true));

        // Single-label names and single-label wildcards are refused.
        assert!(!validate_dns_san("*.com", true));
        assert!(!validate_dns_san("*.internal", true));
        assert!(!validate_dns_san("*.", true));
        assert!(!validate_dns_san("localhost", true));
        assert!(!validate_dns_san("*", true));
        assert!(!validate_dns_san("*.*", true));
        assert!(!validate_dns_san("a.*.b", true));
        assert!(!validate_dns_san("*.a.*", true));
        assert!(!validate_dns_san("a..b", true));

        // CA certificates forbid wildcards completely.
        assert!(validate_dns_san("ca.internal", false));
        assert!(!validate_dns_san("*.svc.example.com", false));

        // 253-octet boundary vs 254-octet rejection.
        let at_cap = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        let over_cap = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        assert_eq!(at_cap.len(), 253);
        assert_eq!(over_cap.len(), 254);
        assert!(validate_dns_san(&at_cap, true));
        assert!(!validate_dns_san(&over_cap, true));
    }

    /// MUT:pki-ca-san-rejected — Purpose::Ca must refuse bad/wildcard SANs
    /// rather than silently dropping them.
    #[test]
    fn ca_request_validates_and_refuses_invalid_or_wildcard_sans() {
        let key = SigningKey::generate(KeyType::P256);
        let dn = DistinguishedName::parse("CN=ca-san,O=Celestia").expect("dn");
        for bad in ["*.svc.internal", "bad san", "singlelabel"] {
            let res = issue(
                &key,
                &dn,
                None,
                &IssueRequest {
                    subject: dn.clone(),
                    subject_public_key: key.verifying_key(),
                    purpose: Purpose::Ca,
                    sans: vec![bad.to_string()],
                    ttl_secs: 3600,
                    not_before_offset_secs: 0,
                    serial: SerialNumber::from(120u8),
                    self_signed: true,
                },
            );
            assert!(
                matches!(res, Err(Error::BadSan(_))),
                "CA request with SAN {bad:?} must be refused, got {res:?}"
            );
        }
    }
}
