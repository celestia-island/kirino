//! Issuance policy: root bootstrap, serial allocation, TTLs.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use der::Encode as _;
use x509_cert::serial_number::SerialNumber;

use crate::{
    key::{KeyType, SigningKey},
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
}

/// A certificate authority: its key pair plus its own certificate.
#[derive(Debug)]
pub struct Issuer {
    key: SigningKey,
    cert: Issued,
    serial: AtomicU64,
}

impl Issuer {
    /// Create a new self-signed root with the given subject.
    pub fn new_root(subject: &str, key_type: KeyType) -> Result<Self, Error> {
        let key = SigningKey::generate(key_type);
        let dn = DistinguishedName::parse(subject)?;
        let serial = SerialNumber::from(1u8);
        let cert = issue(
            &key,
            &dn,
            &IssueRequest {
                subject: dn.clone(),
                subject_public_key: key.verifying_key(),
                purpose: Purpose::Ca,
                sans: vec![],
                ttl_secs: ROOT_TTL.as_secs(),
                serial,
                self_signed: true,
            },
        )?;
        Ok(Self {
            key,
            cert,
            serial: AtomicU64::new(1),
        })
    }

    /// Load an existing root from its PKCS#8 PEM and certificate PEM.
    pub fn from_pem(key_pem: &str, cert_pem: &str) -> Result<Self, Error> {
        let key = SigningKey::from_pkcs8_pem(key_pem)?;
        let cert = crate::x509::verify::parse_cert(cert_pem.as_bytes())?;
        let der = cert.to_der()?;
        Ok(Self {
            key,
            cert: Issued { cert, der },
            serial: AtomicU64::new(1),
        })
    }

    /// Issue a TLS leaf for subject with the given SANs, generating its key.
    pub fn issue_leaf(
        &self,
        subject: &str,
        sans: Vec<String>,
        ttl: Option<Duration>,
    ) -> Result<Issued, Error> {
        let leaf_key = SigningKey::generate(self.key.key_type());
        self.issue_leaf_for(subject, sans, ttl, leaf_key.verifying_key())
    }

    /// Issue a TLS leaf carrying a caller-supplied public key (the enroll path).
    pub fn issue_leaf_for(
        &self,
        subject: &str,
        sans: Vec<String>,
        ttl: Option<Duration>,
        public_key: crate::key::PublicKey,
    ) -> Result<Issued, Error> {
        let serial = self.next_serial()?;
        let dn = DistinguishedName::parse(subject)?;
        let issuer_dn = DistinguishedName::from(self.cert.cert.tbs_certificate().subject().clone());
        Ok(issue(
            &self.key,
            &issuer_dn,
            &IssueRequest {
                subject: dn,
                subject_public_key: public_key,
                purpose: Purpose::Tls,
                sans,
                ttl_secs: ttl.unwrap_or(LEAF_TTL).as_secs(),
                serial,
                self_signed: false,
            },
        )?)
    }

    fn next_serial(&self) -> Result<SerialNumber, Error> {
        let n = self.serial.fetch_add(1, Ordering::SeqCst);
        Ok(SerialNumber::new(&n.to_be_bytes())?)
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
