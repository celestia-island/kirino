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
//! | post-quantum — ML-KEM-768 | `kem` (off by default) | implemented |
//! | post-quantum — ML-KEM-1024 | — | identifier only |
//!
//! Separately, the default-off `rc4` feature carries the RC4 password transport
//! that remote-unlock callers share. RC4 with a transmitted key is obfuscation,
//! not encryption, and is not in the algorithm registry; read the `rc4` module
//! docs before enabling it.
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
//! The dependency runs **`kirino-envelope` → `kirino-crypto`**, never the other
//! way: the envelope's X25519, HKDF-SHA256 and ChaCha20-Poly1305 all come from
//! this crate's `crate::classic` implementations, behind the [`Kex`], [`Kdf`]
//! and [`Aead`] traits. The envelope's own bytes did not change in that move —
//! `kx:v1:` is pinned byte-for-byte by its golden fixtures. A sealed envelope
//! is three things this crate provides, so the envelope belongs on top of the
//! facade; the reverse would make the primitive layer depend on a wire format,
//! which is the inversion that makes a facade unmaintainable.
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
// ML-DSA-65's hedged signatures, `kem` for ML-KEM-768's encapsulation message,
// and `rc4` for its password salt.
#[cfg(any(
    feature = "classic",
    feature = "sm",
    feature = "pq",
    feature = "kem",
    feature = "rc4"
))]
mod random;

#[cfg(feature = "classic")]
pub mod classic;
#[cfg(feature = "kem")]
pub mod kem;
#[cfg(feature = "pq")]
pub mod pq;
#[cfg(feature = "rc4")]
pub mod rc4;
/// Re-exported so a caller holding the result of
/// `pq::MlDsa65Signer::to_seed` or `kem::MlKem768KeyPair::to_seed` need not
/// depend on `zeroize` itself to name or deref it. Present under `pq`, `kem`,
/// or `rc4`; `zeroize` is optional, and a build with none of them has nothing
/// to re-export.
#[cfg(any(feature = "pq", feature = "kem", feature = "rc4"))]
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
