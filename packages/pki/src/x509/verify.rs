//! Certificate parsing and chain verification.
//!
//! MVP scope: issuer-name match, the issuer's CA flag, the leaf's validity
//! window and the leaf's signature under the issuer's key. Path building and
//! revocation are the server's job (short TTL replaces CRL; see the report C2).

use der::{Decode, DecodePem as _, Encode as _};
use x509_cert::{ext::pkix::BasicConstraints, Certificate};

use crate::key;

#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
    #[error("certificate has expired")]
    Expired,
    #[error("certificate is not yet valid")]
    NotYetValid,
    #[error("issuer is not a CA")]
    IssuerNotCa,
    #[error("issuer name mismatch")]
    IssuerMismatch,
    #[error("signature does not verify")]
    BadSignature,
    #[error("unsupported public-key algorithm")]
    UnsupportedKey,
    #[error(transparent)]
    Der(#[from] der::Error),
    #[error(transparent)]
    Key(#[from] key::classic::KeyError),
}

/// Verify that leaf was signed by issuer, is inside its window, and the
/// issuer is a CA.
pub fn verify_chain(leaf: &Certificate, issuer: &Certificate) -> Result<(), VerificationError> {
    if leaf.tbs_certificate().issuer() != issuer.tbs_certificate().subject() {
        return Err(VerificationError::IssuerMismatch);
    }
    let is_ca = issuer
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .ok()
        .flatten()
        .is_some_and(|(_critical, bc)| bc.ca);
    if !is_ca {
        return Err(VerificationError::IssuerNotCa);
    }
    let now = x509_cert::time::Time::now()?.to_unix_duration();
    let v = leaf.tbs_certificate().validity();
    if now < v.not_before.to_unix_duration() {
        return Err(VerificationError::NotYetValid);
    }
    if now > v.not_after.to_unix_duration() {
        return Err(VerificationError::Expired);
    }
    let tbs = leaf.tbs_certificate().to_der()?;
    let sig = leaf.signature().raw_bytes();
    let spki = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()?;
    let key = key::classic::public_key_from_spki_der(&spki)?;
    key::classic::verify_der(&key, &tbs, sig).map_err(|_| VerificationError::BadSignature)
}

/// Parse one PEM or DER certificate.
pub fn parse_cert(bytes: &[u8]) -> Result<Certificate, VerificationError> {
    let cert = Certificate::from_pem(bytes).or_else(|_| Certificate::from_der(bytes))?;
    Ok(cert)
}
