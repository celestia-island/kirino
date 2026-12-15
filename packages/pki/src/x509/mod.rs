//! X.509 construction, parsing and verification.
//!
//! Built on x509-cert's trait-generic builder: its CertificateBuilder takes any
//! Keypair + DynSignatureAlgorithmIdentifier, which is what leaves the ML-DSA
//! door open for M2 without an upstream change.

pub mod builder;
pub mod oid;
pub mod verify;

pub use builder::{issue, DistinguishedName, Error, IssueRequest, Issued, Purpose};
pub use verify::{verify_chain, verify_chain_at, VerificationError};
