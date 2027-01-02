//! P-256 signing keys with the trait surface x509-cert's builder wants.
//!
//! ecdsa 0.17 already implements Keypair, SignatureAlgorithmIdentifier and
//! SignatureBitStringEncoding for its keys, so this module only narrows the
//! curve and adds PEM helpers.

use std::fmt;

use p256::ecdsa::{DerSignature, SigningKey as P256SigningKey, VerifyingKey};

use crate::x509::oid;

/// Which curve a key carries. M2 adds Ed25519 and ML-DSA-65 here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    /// ECDSA on P-256 with SHA-256 (RFC 5758), the ES256 certificate line.
    P256,
}

/// The DER OID of the signature algorithm a P-256 `SigningKey` emits.
pub(crate) const SIGNATURE_ALGORITHM_OID: const_oid::ObjectIdentifier = oid::ECDSA_SHA256;

/// The verifying half, as the SPKI-bearing type x509-cert consumes.
pub type PublicKey = VerifyingKey;

/// A P-256 signing key. Re-exported so callers never name the curve crate.
///
/// `Debug` is hand-written to redact the private scalar so logging an
/// `Issuer` or `IssuedLeaf` can never leak private key material.
#[derive(Clone)]
pub struct SigningKey {
    inner: P256SigningKey,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("key_type", &self.key_type())
            .field("inner", &"<redacted>")
            .finish()
    }
}

impl SigningKey {
    /// Generate a fresh key with the OS CSPRNG.
    pub fn generate(_kind: KeyType) -> Self {
        use crypto_common::Generate as _;
        let mut rng = getrandom::SysRng;
        Self {
            inner: P256SigningKey::try_generate_from_rng(&mut rng).expect("OS CSPRNG"),
        }
    }

    pub fn key_type(&self) -> KeyType {
        KeyType::P256
    }

    /// The verifying half.
    pub fn verifying_key(&self) -> PublicKey {
        *self.inner.verifying_key()
    }

    /// Serialize as an unencrypted PKCS#8 PEM.
    pub fn to_pkcs8_pem(&self) -> Result<String, KeyError> {
        use pkcs8::EncodePrivateKey as _;
        let s = self.inner.to_pkcs8_pem(Default::default())?;
        Ok(s.to_string())
    }

    /// Load from an unencrypted PKCS#8 PEM.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, KeyError> {
        use pkcs8::DecodePrivateKey as _;
        Ok(Self {
            inner: P256SigningKey::from_pkcs8_pem(pem)?,
        })
    }
}

impl signature::Keypair for SigningKey {
    type VerifyingKey = PublicKey;
    fn verifying_key(&self) -> PublicKey {
        *self.inner.verifying_key()
    }
}

impl signature::Signer<DerSignature> for SigningKey {
    fn try_sign(&self, msg: &[u8]) -> signature::Result<DerSignature> {
        self.inner.try_sign(msg)
    }
}

impl spki::DynSignatureAlgorithmIdentifier for SigningKey {
    fn signature_algorithm_identifier(&self) -> spki::Result<spki::AlgorithmIdentifierOwned> {
        self.inner.signature_algorithm_identifier()
    }
}

/// Parse an SPKI document into a verifying key.
pub fn public_key_from_spki_der(der: &[u8]) -> Result<PublicKey, KeyError> {
    use spki::DecodePublicKey as _;
    Ok(VerifyingKey::from_public_key_der(der)?)
}

/// Verify a DER ECDSA signature under a verifying key.
pub fn verify_der(key: &PublicKey, msg: &[u8], sig: &[u8]) -> Result<(), KeyError> {
    use signature::Verifier as _;
    let sig = DerSignature::try_from(sig)?;
    key.verify(msg, &sig)?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error(transparent)]
    Spki(#[from] spki::Error),
    #[error(transparent)]
    Pkcs8(#[from] pkcs8::Error),
    #[error(transparent)]
    Der(#[from] der::Error),
    #[error(transparent)]
    Signature(#[from] signature::Error),
}
