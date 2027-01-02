//! Certificate parsing and chain verification.
//!
//! MVP scope: issuer-name match, the issuer's CA flag, the leaf's validity
//! window and the leaf's signature under the issuer's key. Path building and
//! revocation are the server's job (short TTL replaces CRL; see the report C2).

use der::{Decode, DecodePem as _, Encode as _};
use x509_cert::{
    ext::pkix::{BasicConstraints, KeyUsage, KeyUsages},
    Certificate,
};

use crate::key;

#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
    #[error("certificate has expired")]
    Expired,
    #[error("certificate is not yet valid")]
    NotYetValid,
    #[error("issuer is not a CA")]
    IssuerNotCa,
    #[error("issuer may not sign certificates (KeyUsage lacks keyCertSign)")]
    IssuerCannotSign,
    #[error("issuer has a malformed KeyUsage or BasicConstraints extension")]
    MalformedExtension,
    #[error("issuer certificate has expired")]
    IssuerExpired,
    #[error("issuer certificate is not yet valid")]
    IssuerNotYetValid,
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

/// Verify that `leaf` was signed by `issuer`, is inside its window, and the
/// issuer is a CA, as of now.
pub fn verify_chain(leaf: &Certificate, issuer: &Certificate) -> Result<(), VerificationError> {
    let now = x509_cert::time::Time::now()?.to_unix_duration();
    verify_chain_at(leaf, issuer, now)
}

/// The same check at an explicit instant. Tests drive this with a chosen
/// time because a certificate issued with a zero TTL is only "expired" once
/// the clock has moved past it.
pub fn verify_chain_at(
    leaf: &Certificate,
    issuer: &Certificate,
    now: std::time::Duration,
) -> Result<(), VerificationError> {
    if leaf.tbs_certificate().issuer() != issuer.tbs_certificate().subject() {
        return Err(VerificationError::IssuerMismatch);
    }
    // RFC 5280 §4.2.1.9: an issuer MUST carry BasicConstraints with `cA = TRUE`.
    // A malformed BasicConstraints extension is refused explicitly rather than
    // silently flattened to absent via `.ok()`, matching the KeyUsage guard
    // below (fail-closed). An absent extension is still `IssuerNotCa`.
    let basic_constraints = match issuer.tbs_certificate().get_extension::<BasicConstraints>() {
        Ok(found) => found,
        Err(_) => return Err(VerificationError::MalformedExtension),
    };
    let is_ca = basic_constraints.is_some_and(|(_critical, bc)| bc.ca);
    if !is_ca {
        return Err(VerificationError::IssuerNotCa);
    }
    // The issuer's KeyUsage, when present, must permit signing certificates
    // (RFC 5280 §4.2.1.3). An issuer with NO KeyUsage extension is unrestricted
    // and allowed to sign — that is the RFC reading and what openssl does; a
    // stricter check here would refuse chains every standard verifier
    // accepts (round-4 review). An extension that exists but omits
    // keyCertSign is refused.
    // A KeyUsage extension that is present but malformed must be refused, not
    // silently treated as absent: `get_extension` returning Err means the
    // extension is there and does not decode, which openssl calls an invalid
    // certificate (round-8 review, fail-open).
    let key_usage = match issuer.tbs_certificate().get_extension::<KeyUsage>() {
        Ok(found) => found,
        Err(_) => return Err(VerificationError::MalformedExtension),
    };
    if let Some((_c, ku)) = key_usage {
        if !ku.0.contains(KeyUsages::KeyCertSign) {
            return Err(VerificationError::IssuerCannotSign);
        }
    }
    // The issuer must itself be inside its validity window at verification
    // time; an expired CA does not vouch for anything it signed.
    let iv = issuer.tbs_certificate().validity();
    if now > iv.not_after.to_unix_duration() {
        return Err(VerificationError::IssuerExpired);
    }
    if now < iv.not_before.to_unix_duration() {
        return Err(VerificationError::IssuerNotYetValid);
    }
    let v = leaf.tbs_certificate().validity();
    if now < v.not_before.to_unix_duration() {
        return Err(VerificationError::NotYetValid);
    }
    if now > v.not_after.to_unix_duration() {
        return Err(VerificationError::Expired);
    }
    // The outer signatureAlgorithm must match the signed TBS signature field
    // and name the algorithm this verifier checks (ECDSA with SHA-256).
    // Checking only the raw ECDSA math would accept a certificate whose
    // declared algorithm disagrees with the key and digest actually used.
    let expected_alg = key::classic::SIGNATURE_ALGORITHM_OID;
    if leaf.signature_algorithm().oid != expected_alg
        || leaf.tbs_certificate().signature().oid != expected_alg
    {
        return Err(VerificationError::BadSignature);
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
