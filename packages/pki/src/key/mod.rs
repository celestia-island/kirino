//! Key material for certificate issuance.
//!
//! MVP: ECDSA P-256 (ES256) on the RustCrypto line x509-cert 0.3.1's own
//! test suite exercises (p256 0.14 + ecdsa 0.17 + signature 3). Ed25519
//! (ed25519-dalek 3) and ML-DSA-65 (kirino-crypto's pq feature) arrive in M2
//! on that same signature-3 line; KeyType is the slot they plug into.

pub mod classic;

pub use classic::{KeyType, PublicKey, SigningKey};
