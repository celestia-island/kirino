//! kirino-pki: X.509 issuance, parsing and verification for the kirino family.
//!
//! The library knows certificates and keys. It does not open sockets, read
//! config or touch kirino sessions — that is the CLI/server crate's job.
//! Post-quantum signing (ML-DSA-65, FIPS 204) rides the `pq` feature, which
//! turns on kirino-crypto's ML-DSA line; the classic curves are always here.
//!
//! Layering: kirino-pki-cli -> kirino-pki -> kirino-crypto. The kirino root
//! crate never depends on this one.
//!
//! Crate-level tests live under `tests/` (the crypto and config crates do
//! the same) so this root carries no inline test module.

pub mod ca;
pub mod key;
pub mod store;
pub mod x509;

pub use ca::{Error as CaError, Issuer};
pub use key::{KeyType, PublicKey, SigningKey};
pub use store::{CertificateStore, MemoryStore, Record};
pub use x509::{
    issue, verify_chain, DistinguishedName, IssueRequest, Issued, Purpose, VerificationError,
};
