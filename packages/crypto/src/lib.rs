//! One facade for the kirino family's encryption.
//!
//! A downstream service should be able to name an algorithm and get a working
//! implementation without adding a crypto crate of its own. This crate is that
//! name-to-implementation map, and it covers three families:
//!
//! | family | feature | status in this release |
//! |---|---|---|
//! | classical — SHA-2/SHA-1, HMAC, HKDF-SHA256, AES-256-GCM, ChaCha20-Poly1305, Ed25519, ECDSA P-256, X25519, Argon2id | `classic` (default) | implemented |
//! | ShangMi — SM2 (signature + public-key encryption), SM3, SM4 (GCM, CBC-ETM, CTR) | `sm` (off by default) | implemented |
//! | post-quantum — ML-DSA-65 | `pq` (off by default) | implemented |
//! | post-quantum — ML-KEM-768/1024 | — | identifiers only |
//!
//! # Using it
//!
//! ```rust
//! use kirino_crypto::{AEAD_AES256_GCM, AlgId, Registry, StaticRegistry};
//!
//! let aead = StaticRegistry.aead(AEAD_AES256_GCM).expect("compiled in");
//! let key = vec![0x42u8; aead.key_len()];
//! let nonce = vec![0x24u8; aead.nonce_len()];
//! let sealed = aead.seal(&key, &nonce, b"header", b"payload").unwrap();
//! assert_eq!(aead.open(&key, &nonce, b"header", &sealed).unwrap(), b"payload");
//! ```
//!
//! # What this crate deliberately does not do
//!
//! It does not offer `sign(alg, msg)` or `seal(alg, ...)`. You ask the registry
//! for the implementation of a named algorithm and then call *that* object.
//! The indirection costs one line and buys the thing a facade is most likely to
//! get wrong: an algorithm-agnostic entry point has to hide the differences
//! that matter — SM2's mandatory user id, its two signature encodings, its two
//! ciphertext layouts, the fact that SM4's key is 128 bits while AES-256's is
//! 256. [`alg`] and [`registry`] document the rules in full.
//!
//! # Relationship to `kirino-envelope`
//!
//! Today there is **no edge in either direction**: `kirino-envelope` carries
//! its own `X25519 + KDF + AEAD` and does not use this crate. The intended
//! direction is `kirino-envelope` → `kirino-crypto`, never the other way - a
//! sealed envelope is three things this crate provides, so the envelope belongs
//! on top of the facade, and the reverse would make the primitive layer depend
//! on a wire format. Moving it here is a later, separate change: it must first
//! pin the existing `kx:v1:` bytes as a fixture, since the migration has to be
//! byte-for-byte. Until then this crate's only in-workspace consumer is its own
//! test suite.
//!
//! # Naming conventions used in the docs
//!
//! Algorithm identifiers appear as `family/algo/params`, e.g. `sig/sm2-sm3`.
//! A note that says "verify-only" means the algorithm appears in
//! [`Registry::verifier`] and not in [`Registry::signer`].

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod alg;
pub mod registry;

// OS randomness is only needed by the algorithms that generate keys, salts,
// or nonces, so the module follows the families that do - `pq` included, for
// ML-DSA-65's hedged signatures.
#[cfg(any(feature = "classic", feature = "sm", feature = "pq"))]
mod random;

#[cfg(feature = "classic")]
pub mod classic;
#[cfg(feature = "pq")]
pub mod pq;
/// Re-exported so a caller holding the result of
/// [`pq::MlDsa65Signer::to_seed`] need not depend on `zeroize` itself to name
/// or deref it. Under the same feature as `pq`: `zeroize` is optional, and a
/// bare build has nothing to re-export.
#[cfg(feature = "pq")]
pub use zeroize;
#[cfg(feature = "sm")]
pub mod sm;

pub use alg::{
    Aead, AeadStrength, AlgId, Digest, Error, Kdf, Kem, Kex, Mac, PasswordHash, Result,
    SigEncoding, Signer, Sm2PkeMode, Verifier, AEAD_AES256_GCM, AEAD_CHACHA20POLY1305,
    AEAD_SM4_CBC_ETM, AEAD_SM4_CTR, AEAD_SM4_GCM, HASH_SHA1, HASH_SHA2_256, HASH_SM3,
    KDF_HKDF_SHA256, KEM_ML_KEM_1024, KEM_ML_KEM_768, KEX_SM2, KEX_X25519, MAC_HMAC_SHA1,
    MAC_HMAC_SHA256, PASSWORD_ARGON2ID, SIG_ECDSA_P256_SHA256, SIG_ED25519, SIG_ML_DSA_65,
    SIG_SM2_SM3,
};
pub use registry::{pq_slots, Registry, StaticRegistry};
