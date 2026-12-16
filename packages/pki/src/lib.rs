//! kirino-pki: X.509 issuance, parsing and verification for the kirino family.
//!
//! The library knows certificates and keys. It does not open sockets, read
//! config or touch kirino sessions — that is the CLI/server crate's job.
//! Today the library issues and verifies ECDSA P-256 (ES256) certificates on
//! the RustCrypto line x509-cert 0.3 itself tests with (p256 0.14 / ecdsa 0.17
//! / signature 3). Ed25519 and ML-DSA-65 (FIPS 204, via kirino-crypto's `pq`
//! feature) are the next milestone; `KeyType` is the slot they plug into.
//!
//! Layering: kirino-pki-cli -> kirino-pki -> x509-cert. The kirino root crate
//! never depends on this one, and this crate does not depend on it either.
//!
//! Crate-level tests live under `tests/` (the crypto and config crates do
//! the same) so this root carries no inline test module.

pub mod ca;
pub mod key;
pub mod store;
pub mod x509;

pub use ca::{Error as CaError, IssuedLeaf, Issuer};
pub use key::{KeyType, PublicKey, SigningKey};
pub use store::{CertificateStore, MemoryStore, Record};
pub use x509::{
    issue, verify_chain, verify_chain_at, DistinguishedName, IssueRequest, Issued, Purpose,
    VerificationError,
};
