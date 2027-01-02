//! Issuance policy: root bootstrap, serial allocation, TTLs.

use std::time::Duration;

use der::Encode as _;
use x509_cert::{ext::pkix::BasicConstraints, serial_number::SerialNumber, Certificate};

use crate::{
    key::{KeyType, PublicKey, SigningKey},
    x509::{issue, DistinguishedName, IssueRequest, Issued, Purpose},
};

/// Default TTLs. Short leaf TTLs are the revocation story (the report's C2).
pub const LEAF_TTL: Duration = Duration::from_secs(24 * 3600);
pub const ROOT_TTL: Duration = Duration::from_secs(10 * 365 * 24 * 3600);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    X509(#[from] crate::x509::Error),
    #[error(transparent)]
    Key(#[from] crate::key::classic::KeyError),
    #[error(transparent)]
    Verify(#[from] crate::x509::VerificationError),
    #[error(transparent)]
    Der(#[from] der::Error),
    #[error(transparent)]
    Spki(#[from] spki::Error),
    #[error("OS randomness unavailable")]
    Random,
    #[error("the private key does not match the certificate's public key")]
    KeyCertMismatch,
    #[error("the certificate is not a CA (BasicConstraints cA must be TRUE)")]
    NotACa,
    #[error("the issuer certificate has a malformed SKI or BasicConstraints extension")]
    MalformedExtension,
}

/// A fresh RFC 5280 serial: 128 random bits with the top bit cleared so the
/// INTEGER is positive, well under the 20-octet limit. Random rather than a
/// counter because the CLI reloads the root from PEM on every invocation — a
/// counter would restart at 1 each time and mint duplicate serials (review
/// finding S1 on the first cut).
fn fresh_serial() -> Result<SerialNumber, Error> {
    let mut buf = [0u8; 16];
    rand_core::TryRng::try_fill_bytes(&mut getrandom::SysRng, &mut buf)
        .map_err(|_| Error::Random)?;
    buf[0] &= 0x7f;
    Ok(SerialNumber::new(&buf)?)
}

/// Check whether `cert`'s SubjectPublicKeyInfo DER matches the DER encoding of
/// `key`.
fn spki_matches(cert: &Certificate, key: &PublicKey) -> Result<bool, Error> {
    let cert_spki = cert.tbs_certificate().subject_public_key_info().to_der()?;
    let key_spki = spki::SubjectPublicKeyInfoOwned::from_key(key)?.to_der()?;
    Ok(cert_spki == key_spki)
}

/// A freshly issued leaf: the certificate plus the private key that was
/// generated for it. The key is returned, never dropped, because an issued
/// certificate whose key is lost is useless (first review round, S1).
#[derive(Debug)]
pub struct IssuedLeaf {
    pub cert: Issued,
    pub key: SigningKey,
}

/// A certificate authority: its key pair plus its own certificate.
#[derive(Debug)]
pub struct Issuer {
    key: SigningKey,
    cert: Issued,
}

impl Issuer {
    /// Create a new self-signed root with the given subject.
    pub fn new_root(subject: &str, key_type: KeyType) -> Result<Self, Error> {
        let key = SigningKey::generate(key_type);
        let dn = DistinguishedName::parse(subject)?;
        let serial = fresh_serial()?;
        let cert = issue(
            &key,
            &dn,
            None,
            &IssueRequest {
                subject: dn.clone(),
                subject_public_key: key.verifying_key(),
                purpose: Purpose::Ca,
                sans: vec![],
                ttl_secs: ROOT_TTL.as_secs(),
                not_before_offset_secs: 0,
                serial,
                self_signed: true,
            },
        )?;
        Ok(Self { key, cert })
    }

    /// Load an existing root from its PKCS#8 PEM and certificate PEM.
    ///
    /// The key must match the certificate's public key, and the certificate
    /// itself must be a CA (`BasicConstraints` with `cA = TRUE`). Loading a
    /// non-CA leaf as an issuer would mint certificates that fail verification
    /// immediately (round-1 review, S2; Layer 0 QA hardening).
    pub fn from_pem(key_pem: &str, cert_pem: &str) -> Result<Self, Error> {
        let key = SigningKey::from_pkcs8_pem(key_pem)?;
        let cert = crate::x509::verify::parse_cert(cert_pem.as_bytes())?;
        if !spki_matches(&cert, &key.verifying_key())? {
            return Err(Error::KeyCertMismatch);
        }
        let basic_constraints = match cert.tbs_certificate().get_extension::<BasicConstraints>() {
            Ok(found) => found,
            Err(_) => return Err(Error::MalformedExtension),
        };
        if !basic_constraints.is_some_and(|(_critical, bc)| bc.ca) {
            return Err(Error::NotACa);
        }
        let der = cert.to_der()?;
        Ok(Self {
            key,
            cert: Issued { cert, der },
        })
    }

    /// Issue a TLS leaf for subject with the given SANs, generating its key
    /// and handing the key back alongside the certificate.
    pub fn issue_leaf(
        &self,
        subject: &str,
        sans: Vec<String>,
        ttl: Option<Duration>,
    ) -> Result<IssuedLeaf, Error> {
        let leaf_key = SigningKey::generate(self.key.key_type());
        let cert = self.issue_leaf_for(subject, sans, ttl, leaf_key.verifying_key())?;
        // Invariant: the returned key is the one the certificate names,
        // checked here so no caller can hand out an unusable pair (round-4
        // review; the CLI test pins the behaviour, this makes it a library
        // guarantee).
        if !spki_matches(&cert.cert, &leaf_key.verifying_key())? {
            return Err(Error::KeyCertMismatch);
        }
        Ok(IssuedLeaf {
            cert,
            key: leaf_key,
        })
    }

    /// Issue a TLS leaf carrying a caller-supplied public key (the enroll path).
    pub fn issue_leaf_for(
        &self,
        subject: &str,
        sans: Vec<String>,
        ttl: Option<Duration>,
        public_key: PublicKey,
    ) -> Result<Issued, Error> {
        let serial = fresh_serial()?;
        let dn = DistinguishedName::parse(subject)?;
        let issuer_dn = DistinguishedName::from(self.cert.cert.tbs_certificate().subject().clone());
        // AKI must mirror the root's own SKI extension, whatever method
        // produced it (ours is the method-1 hash, an externally generated
        // root may use RFC 7093 method 2).
        // Mirror the issuer's SKI extension. A malformed extension is
        // refused rather than silently read as "no SKI" and hashed — the
        // same fail-open shape the verify path had (round-9 review).
        let issuer_ski = match self
            .cert
            .cert
            .tbs_certificate()
            .get_extension::<x509_cert::ext::pkix::SubjectKeyIdentifier>()
        {
            Ok(found) => found.map(|(_c, ski)| ski.0.clone()),
            Err(_) => return Err(Error::MalformedExtension),
        };
        Ok(issue(
            &self.key,
            &issuer_dn,
            issuer_ski,
            &IssueRequest {
                subject: dn,
                subject_public_key: public_key,
                purpose: Purpose::Tls,
                sans,
                ttl_secs: ttl.unwrap_or(LEAF_TTL).as_secs(),
                not_before_offset_secs: 0,
                serial,
                self_signed: false,
            },
        )?)
    }

    /// SHA-256 of the root's DER, as lowercase hex — the trust anchor users pin.
    pub fn fingerprint(&self) -> String {
        use sha2::Digest as _;
        let h = sha2::Sha256::digest(&self.cert.der);
        h.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The root's subject DN as an RFC 4514 string.
    pub fn subject(&self) -> String {
        self.cert.cert.tbs_certificate().subject().to_string()
    }

    /// The root certificate.
    pub fn certificate(&self) -> &Issued {
        &self.cert
    }

    /// The root's signing key (for signing CRLs or further roots).
    pub fn key(&self) -> &SigningKey {
        &self.key
    }
}
