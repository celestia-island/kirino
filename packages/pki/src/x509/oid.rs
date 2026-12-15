//! Algorithm OIDs kirino-pki puts on certificates.
//!
//! Classic curves are the RFC 5480 / RFC 8410 assignments; the post-quantum
//! ones are the IETF LAMPs assignments (RFC 9881 for ML-DSA). Keeping them
//! here — rather than borrowing a crate's table — is what lets the signer
//! adapter below stay algorithm-generic.

use const_oid::ObjectIdentifier;

/// Ed25519 signature (RFC 8410 §3).
pub const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// ECDSA with SHA-256 (RFC 5758 §3.2).
pub const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
/// id-ecPublicKey (RFC 5480 §2.1.1).
pub const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// P-256 named curve (RFC 5480 §2.1.1.1).
pub const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// id-ml-dsa-65 (RFC 9881: id-ml-dsa-44=17, id-ml-dsa-65=18, id-ml-dsa-87=19).
#[cfg(feature = "pq")]
pub const ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");

/// Signature OID for a kirino algorithm identifier.
pub fn signature_oid(alg: &str) -> Option<ObjectIdentifier> {
    match alg {
        "Ed25519" | "ed25519" => Some(ED25519),
        "ES256" | "ecdsa-p256-sha256" | "p256" => Some(ECDSA_SHA256),
        #[cfg(feature = "pq")]
        "ML-DSA-65" | "ml-dsa-65" => Some(ML_DSA_65),
        _ => None,
    }
}

/// Public-key (SPKI) algorithm OID for a kirino algorithm identifier.
pub fn public_key_oid(alg: &str) -> Option<ObjectIdentifier> {
    match alg {
        "Ed25519" | "ed25519" => Some(ED25519),
        "ES256" | "ecdsa-p256-sha256" | "p256" => Some(EC_PUBLIC_KEY),
        #[cfg(feature = "pq")]
        "ML-DSA-65" | "ml-dsa-65" => Some(ML_DSA_65),
        _ => None,
    }
}
