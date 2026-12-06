//! Algorithm identifiers and the shape every implementation has to answer.
//!
//! # Why a string, not a number
//!
//! An algorithm is identified by [`AlgId(&'static str)`](AlgId) — a three-part
//! lowercase hyphenated name, `<family>/<algo>/<params>`, with parameters
//! omitted when there are none (`hash/sha2-256`, `aead/sm4-gcm`,
//! `sig/ecdsa-p256-sha256`). Two reasons:
//!
//! * IANA's JOSE and COSE registries gain entries every few months (the
//!   ML-DSA family was allocated across 2025-2026). A numeric primary key
//!   would couple this crate's releases to a registry it does not own.
//! * The name is what an audit reads. `aead/sm4-gcm` says which cipher, which
//!   mode, and — unlike a bare `0x03` — cannot be confused with AES-GCM.
//!
//! Numeric mappings are a separate conversion ([`AlgId::cose_alg`] here; a
//! JOSE mapping belongs next to whatever emits JOSE), so a registry update is
//! an addition rather than a renumbering.
//!
//! # The three rules that keep this facade honest
//!
//! A "unified crypto facade" is easy to write so that it lies. This one is
//! held to three rules, and [`tests`] checks each of them:
//!
//! 1. **Every implementation can answer for itself.** Each trait has [`alg`]
//!    plus the size that matters for its kind (`digest_len`, `mac_len`,
//!    `key_len`, `sig_len`, `output_len`). No caller has to assume 32 bytes.
//! 2. **There is no algorithm-agnostic `sign` or `seal`.** You name the
//!    algorithm, ask the registry for that implementation, and then talk to
//!    that concrete trait object. A blanket `sign(alg, msg)` would have to
//!    paper over SM2's mandatory user id and its two signature encodings —
//!    exactly the differences that make signatures worth checking.
//! 3. **Unsupported is an `Err` or `None`, never a substitute.** A registry
//!    lookup returns `Option`, so a caller that forgets to handle `None` fails
//!    to compile rather than quietly getting a weaker algorithm. Operations
//!    that exist in the interface but not in the implementation return
//!    [`Error::Unsupported`].
//!
//! [`alg`]: Digest::alg
//! [`tests`]: #tests

use std::fmt;

/// The name of an algorithm, e.g. `"aead/sm4-gcm"`.
///
/// Construction is free ([`AlgId`] is a newtype over `&'static str`), but the
/// constants below are the only names the built-in registry answers to. A
/// string that does not match one of them is a lookup miss, not an error.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlgId(pub &'static str);

impl AlgId {
    /// The name as it appears in manifests, logs, and audit tables.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }

    /// The family segment — `hash`, `mac`, `aead`, `sig`, `kex`, `kem`,
    /// `kdf`, `password` — i.e. which trait to ask the registry for.
    #[must_use]
    pub fn family(self) -> &'static str {
        self.0.split('/').next().unwrap_or(self.0)
    }

    /// The COSE algorithm number, when IANA has assigned one.
    ///
    /// `None` means "no IANA number" — not "unknown algorithm". The SM family
    /// has no COSE algorithm entries at all, and ML-KEM has none either (the
    /// COSE registry defines no KEM algorithms). Returning `Option` here keeps
    /// that absence visible instead of inventing a number.
    #[must_use]
    pub fn cose_alg(self) -> Option<i16> {
        match self.0 {
            "hash/sha2-256" => Some(-16),
            "hash/sha1" => Some(-14),
            "mac/hmac-sha256" => Some(5),
            "aead/aes256-gcm" => Some(3),
            "aead/chacha20poly1305" => Some(10),
            "sig/ed25519" => Some(-8),
            "sig/ecdsa-p256-sha256" => Some(-7),
            "sig/ml-dsa-65" => Some(-49),
            _ => None,
        }
    }
}

impl fmt::Display for AlgId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl fmt::Debug for AlgId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AlgId({:?})", self.0)
    }
}

// --- hash -----------------------------------------------------------------

/// A hash function.
pub const HASH_SHA2_256: AlgId = AlgId("hash/sha2-256");
/// SHA-1. **Only for TOTP** (RFC 6238's default `HMAC-SHA1`); see
/// [`HashSha1`].
pub const HASH_SHA1: AlgId = AlgId("hash/sha1");
/// SM3 (GB/T 32905-2016).
pub const HASH_SM3: AlgId = AlgId("hash/sm3");

// --- mac ------------------------------------------------------------------

/// HMAC-SHA256.
pub const MAC_HMAC_SHA256: AlgId = AlgId("mac/hmac-sha256");
/// HMAC-SHA1. **Only for TOTP**; see [`HashSha1`].
pub const MAC_HMAC_SHA1: AlgId = AlgId("mac/hmac-sha1");

// --- aead -----------------------------------------------------------------

/// AES-256-GCM (NIST SP 800-38D).
pub const AEAD_AES256_GCM: AlgId = AlgId("aead/aes256-gcm");
/// ChaCha20-Poly1305 (RFC 8439).
pub const AEAD_CHACHA20POLY1305: AlgId = AlgId("aead/chacha20poly1305");
/// SM4-GCM: SM4 in Galois/Counter mode (RFC 8998 §3.5.1).
pub const AEAD_SM4_GCM: AlgId = AlgId("aead/sm4-gcm");
/// SM4-CBC with encrypt-then-MAC under HMAC-SM3.
pub const AEAD_SM4_CBC_ETM: AlgId = AlgId("aead/sm4-cbc-etm");
/// SM4-CTR. **Unauthenticated** — see [`Sm4Ctr`]; the name is `aead/*` by
/// position in the interface, not by property.
pub const AEAD_SM4_CTR: AlgId = AlgId("aead/sm4-ctr");

// --- signature ------------------------------------------------------------

/// Ed25519 (RFC 8032).
pub const SIG_ED25519: AlgId = AlgId("sig/ed25519");
/// ECDSA over P-256 with SHA-256 (RFC 6979 deterministic nonces).
pub const SIG_ECDSA_P256_SHA256: AlgId = AlgId("sig/ecdsa-p256-sha256");
/// SM2 signatures over SM3 (GB/T 32918.2-2016), with an explicit user id.
pub const SIG_SM2_SM3: AlgId = AlgId("sig/sm2-sm3");
/// ML-DSA-65 (FIPS 204). Implemented behind the default-off `pq` feature; see
/// `pq`.
pub const SIG_ML_DSA_65: AlgId = AlgId("sig/ml-dsa-65");

// --- key exchange ---------------------------------------------------------

/// X25519 one-step Diffie-Hellman (RFC 7748).
pub const KEX_X25519: AlgId = AlgId("kex/x25519");
/// SM2 key exchange (GB/T 32918.3-2016). **Not implemented anywhere yet** —
/// `sm2 0.14` does not provide it; see [`Kex`].
pub const KEX_SM2: AlgId = AlgId("kex/sm2");

// --- key derivation -------------------------------------------------------
//
// HKDF-SHA256 keeps its OWN identifier rather than reusing `hash/sha2-256`.
// Two things a caller reads off an `AlgId` would then be wrong: `family()`
// would say `hash` for a key-derivation step, and a registry lookup could not
// tell which trait the caller wanted — the same string would name both a
// `digest` and a `derive`, and a typo that reached the wrong accessor would
// have to be caught at runtime. The identifiers are what an audit record and
// a stored configuration contain, so "which operation" belongs in the name.

/// HKDF-SHA256 (RFC 5869) over SHA-256 as the extract/expand hash.
pub const KDF_HKDF_SHA256: AlgId = AlgId("kdf/hkdf-sha256");

// --- key encapsulation (post-quantum) -------------------------------------

/// ML-KEM-768 (FIPS 203). Implemented behind the default-off `kem` feature; see
/// [`kem`](crate::kem).
pub const KEM_ML_KEM_768: AlgId = AlgId("kem/ml-kem-768");
/// ML-KEM-1024 (FIPS 203). **Declared, not implemented** — `ml-kem 0.3` ships
/// the parameter set, so this is scope rather than availability; see the note
/// at the end of [`kem`](crate::kem).
pub const KEM_ML_KEM_1024: AlgId = AlgId("kem/ml-kem-1024");

// --- password -------------------------------------------------------------

/// Argon2id, PHC string form.
pub const PASSWORD_ARGON2ID: AlgId = AlgId("password/argon2id");

/// Signature encoding, when the algorithm has more than one.
///
/// SM2 defines both a fixed `r ‖ s` concatenation and an ASN.1 `SEQUENCE` of
/// the two integers; a verifier that assumes one rejects the other. ECDSA has
/// the same two faces. Making the encoding a parameter — rather than picking
/// one — is what keeps a signature from round-tripping into a format its
/// producer never meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SigEncoding {
    /// `r ‖ s`, each `ceil(bits/8)` bytes (SM2: 32+32; ECDSA P-256: 32+32).
    Raw,
    /// ASN.1 `SEQUENCE { r INTEGER, s INTEGER }` (DER).
    Der,
}

/// SM2 public-key encryption layout.
///
/// `C1` is the ephemeral curve point, `C2` the ciphertext, `C3` the SM3 hash
/// tag. GB/T 32918.4-2016 and OpenSSL use `C1C3C2`; the older `C1C2C3` order
/// still appears in deployed systems, so both are exposed rather than
/// silently normalised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Sm2PkeMode {
    /// `C1 ‖ C2 ‖ C3` — the pre-2016 order.
    C1C2C3,
    /// `C1 ‖ C3 ‖ C2` — the modern order, and `sm2`'s default.
    C1C3C2,
}

/// Everything that can go wrong at the facade boundary.
///
/// The variants that matter for the "do not pretend to be uniform" rule are
/// [`Unsupported`](Error::Unsupported) (the interface method exists, the
/// implementation does not) and [`InvalidLength`](Error::InvalidLength) (a key,
/// nonce, tag, or signature is not the size this algorithm requires).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// This implementation does not provide the requested operation.
    ///
    /// The canonical member: [`Kex`] for [`KEX_SM2`]. Never returned as a
    /// stand-in for a real failure — a caller that sees it is asking for
    /// something the crate has documented as absent.
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    /// A key, nonce, tag, signature, or output length is wrong for this
    /// algorithm. Carries what was required and what arrived.
    #[error("invalid length: expected {expected} bytes of {what}, got {actual}")]
    InvalidLength {
        /// What the length applies to (`"key"`, `"nonce"`, `"tag"`, ...).
        what: &'static str,
        /// Bytes the algorithm requires.
        expected: usize,
        /// Bytes supplied.
        actual: usize,
    },
    /// Authentication failed: the tag, MAC, or signature does not verify.
    ///
    /// Deliberately one variant for all three so a caller cannot accidentally
    /// branch on a distinction that leaks information about the key.
    #[error("authentication failed")]
    Authentication,
    /// A signature is the right length but is not a valid signature over the
    /// message under this key.
    ///
    /// Distinct from [`Authentication`](Error::Authentication), which predates
    /// any signature-verifying algorithm the family had: Ed25519, ECDSA, and
    /// SM2 all reused it. The algorithms added later — ML-DSA-65 here — report
    /// through this variant instead. A caller that must reject on either should
    /// match both; the older variants are kept rather than migrated in place
    /// because a silent rename of what existing callers match on is worse than
    /// a redundant variant.
    #[error("invalid signature")]
    InvalidSignature,
    /// Signing failed inside the primitive, with no more specific cause to
    /// report. For ML-DSA-65 this covers the rejection-sampling loop AND a
    /// hedged signature's randomness draw: `ml-dsa` folds both into one error,
    /// so a caller cannot tell them apart here either.
    #[error("signing failed")]
    Signing,
    /// The bytes are not a valid value of their type (a curve point off the
    /// curve, a non-canonical scalar, a malformed DER signature, a PHC string
    /// this crate cannot parse).
    #[error("malformed input: {0}")]
    Malformed(&'static str),
    /// The operating system's random number generator failed.
    #[error("randomness source failed")]
    Random,
    /// A password hash string uses a variant or parameters this crate does not
    /// produce or accept as a verifier.
    #[error("unsupported password hash parameters: {0}")]
    PasswordParams(&'static str),
}

impl Error {
    /// Helper for the length-check sites, so the `expected` field never goes
    /// stale relative to the algorithm's own report.
    #[cfg_attr(not(any(feature = "classic", feature = "sm")), allow(dead_code))]
    pub(crate) fn length(what: &'static str, expected: usize, actual: usize) -> Self {
        Error::InvalidLength {
            what,
            expected,
            actual,
        }
    }
}

/// Result alias for the facade.
pub type Result<T> = std::result::Result<T, Error>;

/// The random-number interface a caller hands to
/// [`Kex::generate_with`], named here so that using it does not require a
/// `rand_core` dependency of one's own.
///
/// It is `rand_core`'s infallible `Rng` from the major the algorithm crates
/// already resolve (0.10 — the one under `getrandom`, `x25519-dalek`, `sm2`
/// and `ml-dsa`). The trait is re-exported through `getrandom`, the one
/// randomness crate this facade depends on unconditionally enough to name it;
/// a caller implements it over any generator (or asks its own crate for the
/// impl) and passes `&mut` to `generate_with`.
pub use getrandom::rand_core::Rng;

// --- traits ---------------------------------------------------------------

/// A hash function.
pub trait Digest: Send + Sync {
    /// Which algorithm this is.
    fn alg(&self) -> AlgId;
    /// Digest `msg`. The output is exactly [`digest_len`](Self::digest_len).
    fn digest(&self, msg: &[u8]) -> Vec<u8>;
    /// Output length in bytes. SHA-1 reports 20, SHA-256 and SM3 report 32;
    /// never assume the same across algorithms.
    fn digest_len(&self) -> usize;
    /// The block size in bytes (64 for SHA-1/SHA-256, 64 for SM3), which
    /// HMAC and length-extension-prone constructions need.
    fn block_len(&self) -> usize;
}

/// A keyed message authentication code.
pub trait Mac: Send + Sync {
    /// Which algorithm this is (SHA-1-backed HMAC exists only for TOTP).
    fn alg(&self) -> AlgId;
    /// MAC `msg` under `key`. The key length is free; the output length is
    /// [`mac_len`](Self::mac_len).
    fn mac(&self, key: &[u8], msg: &[u8]) -> Result<Vec<u8>>;
    /// Constant-time check of `tag` against the recomputed MAC.
    fn verify(&self, key: &[u8], msg: &[u8], tag: &[u8]) -> Result<()>;
    /// Output length in bytes.
    fn mac_len(&self) -> usize;
}

/// An authenticated-encryption-with-associated-data construction.
///
/// Implementations differ in key size (AES-256 and ChaCha20 want 32, SM4 wants
/// 16) and in what they actually guarantee (see [`aead_strength`]). Ask
/// [`key_len`](Self::key_len) and [`nonce_len`](Self::nonce_len) rather than
/// assuming, and check [`is_authenticated`](Self::is_authenticated) before
/// treating the output as tamper-evident.
pub trait Aead: Send + Sync {
    /// Which algorithm this is.
    fn alg(&self) -> AlgId;
    /// Encrypt `plaintext` with `key` under `nonce`, authenticating `aad`.
    ///
    /// The returned bytes are ciphertext with the tag appended. `aad` is
    /// authenticated, not encrypted: both sides must supply the same bytes.
    fn seal(&self, key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>>;
    /// Decrypt and verify. Returns the plaintext only when the tag matches.
    fn open(&self, key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>>;
    /// Key size in bytes. This is a runtime fact, not 32 for everyone.
    fn key_len(&self) -> usize;
    /// Nonce size in bytes.
    fn nonce_len(&self) -> usize;
    /// Tag size in bytes.
    fn tag_len(&self) -> usize;
    /// Whether [`seal`](Self::seal) output is tamper-evident.
    ///
    /// `false` for SM4-CTR, which is a stream cipher with no authentication —
    /// it is in this trait because a caller reaches it through the same
    /// `aead/*` identifier, and this method is how that caller finds out.
    fn is_authenticated(&self) -> bool;
}

/// A key-derivation function.
///
/// One shape fits every KDF the family uses: an input keying material, an
/// optional salt, a context string, and a requested output length. It is
/// deliberately narrower than the RFCs it covers — HKDF-Extract's PRK is an
/// internal detail of [`KDF_HKDF_SHA256`], not something a caller passes in — and
/// wider than "hash it": [`derive`](Self::derive) answers a *variable* length,
/// which is the whole reason a KDF exists next to [`Digest`].
///
/// The output length is checked, never padded or truncated silently: an
/// implementation reports [`Error::InvalidLength`] with the maximum it can
/// produce, because a caller that asks for 64 bytes from an HKDF with SHA-256
/// (whose ceiling is 255×32 = 8160) and silently gets 32 would derive a key of
/// a different size than the one it and its peer agreed on.
pub trait Kdf: Send + Sync {
    /// Which algorithm this is.
    fn alg(&self) -> AlgId;
    /// Derive `okm_len` bytes from `ikm`, salted with `salt` and bound to
    /// `info` (the context: a protocol tag, a purpose string, a peer's key).
    ///
    /// `salt = None` means "no salt", which RFC 5869 §2.2 defines as a
    /// HashLen-long zero string. An empty `Some(&[])` is NOT the same thing —
    /// an empty HMAC key and a zero block are different keys — so the choice
    /// is the caller's to state rather than a convention to guess at.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] when `okm_len` exceeds
    /// [`max_output_len`](Self::max_output_len) and
    /// [`Error::Unsupported`] for an implementation that draws its output from
    /// somewhere this interface does not reach.
    fn derive(
        &self,
        okm_len: usize,
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
    ) -> Result<Vec<u8>>;
    /// The longest output this implementation can produce in one call.
    ///
    /// For HKDF it is `255 × hash_len` (RFC 5869 §2.3): the counter block is
    /// one octet, so no more than 255 blocks exist.
    fn max_output_len(&self) -> usize;
}

/// A digital signature that can be produced.
///
/// Some algorithms can only verify ([`Verifier`] without a `Signer`). The
/// facade does not pretend the two are the same: ECDSA P-256 is verify-only
/// here because the family's only use of it is WebAuthn assertion checking,
/// where the private key is the authenticator's.
pub trait Signer: Send + Sync {
    /// Which algorithm this is.
    fn alg(&self) -> AlgId;
    /// Sign `msg`; the signature is [`sig_len`](Self::sig_len) bytes, or the
    /// length of its DER form when that is what the algorithm emits.
    ///
    /// Where the algorithm admits a randomized mode (ML-DSA-65's hedged
    /// form), this is it: two calls over one message differ. Deterministic
    /// signing is the algorithm's own extra method, not this one. A keyless
    /// description of an algorithm answers [`Error::Unsupported`] here; a
    /// failure inside the primitive answers [`Error::Signing`].
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>>;
    /// The public key in this algorithm's canonical encoding.
    fn public_key(&self) -> Vec<u8>;
    /// Signature length in bytes, or `None` when the length varies (DER).
    fn sig_len(&self) -> Option<usize>;
    /// The encoding [`sign`](Self::sign) emits.
    fn sig_encoding(&self) -> SigEncoding;
}

/// A digital signature that can be checked.
pub trait Verifier: Send + Sync {
    /// Which algorithm this is.
    fn alg(&self) -> AlgId;
    /// Verify `sig` over `msg`.
    fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<()>;
    /// Signature length in bytes, or `None` when the length varies (DER).
    fn sig_len(&self) -> Option<usize>;
    /// The encoding [`verify`](Self::verify) expects.
    fn sig_encoding(&self) -> SigEncoding;
}

/// A key-agreement primitive.
///
/// Only one-step Diffie-Hellman is offered. SM2 key exchange is **not** a
/// one-step DH — it carries `ZA`/`ZB` user-id hashes and a cofactor check
/// (`S = [h·t]P`) across six steps — so it cannot be squeezed into this
/// signature without losing exactly the properties that make it SM2. Asking
/// the registry for [`KEX_SM2`] therefore returns `None`, and an interface
/// that reaches this trait through that identifier returns
/// [`Error::Unsupported`].
pub trait Kex: Send + Sync {
    /// Which algorithm this is.
    fn alg(&self) -> AlgId;
    /// Derive a fresh key pair.
    fn generate(&self) -> Result<(Vec<u8>, Vec<u8>)>;
    /// Derive a key pair from `rng` instead of the OS source.
    ///
    /// This exists for reproducible test vectors and for hosts that draw
    /// their randomness from somewhere else (a DRBG, a HSM). It is the same
    /// generation step [`generate`](Self::generate) performs, with the draw
    /// replaced — NOT a second, separately derived construction, which is the
    /// way two "identical" key generators silently diverge. Clamping and the
    /// public-key derivation are the implementation's, exactly as in
    /// `generate`.
    ///
    /// A caller must still pass a cryptographic generator: the returned
    /// secret is only as good as the bytes it came from.
    fn generate_with(&self, rng: &mut dyn Rng) -> Result<(Vec<u8>, Vec<u8>)>;
    /// The public key for a private key.
    fn public_key(&self, secret: &[u8]) -> Result<Vec<u8>>;
    /// The shared secret from one private key and the peer's public key.
    fn agree(&self, secret: &[u8], peer_public: &[u8]) -> Result<Vec<u8>>;
    /// Private- and public-key sizes in bytes.
    fn key_len(&self) -> usize;
}

/// A key-encapsulation mechanism (post-quantum).
///
/// One implementation, [`MlKem768`](crate::kem::MlKem768) (FIPS 203, behind the
/// default-off `kem` feature): [`KEM_ML_KEM_768`] resolves through
/// [`Registry::kem`](crate::Registry::kem) exactly when that feature is on, and
/// [`KEM_ML_KEM_1024`] is a miss in every build.
///
/// Unlike [`Signer`] and [`Verifier`], a KEM needs no keyless stand-in: both
/// methods take their key as an argument, so the registry can return the real
/// implementation and there is no ambient-key problem to paper over.
///
/// **`decapsulate` does not authenticate.** FIPS 203 decapsulation is
/// implicitly rejecting — a ciphertext that does not belong to the key yields a
/// different shared secret rather than an error — so the only failure this
/// trait reports is a length mismatch. Confirming the secret is the caller's
/// step, at the layer that can tell a right key from a wrong one.
///
/// [`Registry`]: crate::Registry
pub trait Kem: Send + Sync {
    /// Which algorithm this is.
    fn alg(&self) -> AlgId;
    /// Encapsulate a fresh shared secret to `public_key`; returns
    /// `(ciphertext, shared_secret)`.
    fn encapsulate(&self, public_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>)>;
    /// Recover the shared secret from a ciphertext.
    fn decapsulate(&self, secret_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>>;
    /// Ciphertext length in bytes.
    fn ciphertext_len(&self) -> usize;
    /// Shared-secret length in bytes.
    fn shared_secret_len(&self) -> usize;
}

/// Password hashing that carries its own parameters.
///
/// [`verify`](Self::verify) takes the stored string, not a salt and a length:
/// Argon2's PHC form is self-describing (`$argon2id$v=19$m=...,t=...,p=...`), so
/// the parameters travel with the hash. A verifier that takes only a salt
/// would need the parameters from somewhere else — and "somewhere else" is how
/// work factors silently drift.
pub trait PasswordHash: Send + Sync {
    /// Which algorithm this is.
    fn alg(&self) -> AlgId;
    /// Hash `password` under a fresh random salt; returns a PHC string.
    fn hash(&self, password: &[u8]) -> Result<String>;
    /// Check `password` against a stored PHC string.
    fn verify(&self, stored: &str, password: &[u8]) -> Result<()>;
    /// The memory cost, in KiB.
    fn memory_kib(&self) -> u32;
    /// The iteration (time) cost.
    fn iterations(&self) -> u32;
    /// The parallelism.
    fn parallelism(&self) -> u32;
}

/// What an [`Aead`] actually guarantees, for callers that need to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadStrength {
    /// Encryption plus a tag (AES-GCM, ChaCha20-Poly1305, SM4-GCM,
    /// SM4-CBC-ETM).
    Authenticated,
    /// Confidentiality only: no tag, tampering is undetected (SM4-CTR).
    ConfidentialityOnly,
}

impl dyn Aead {
    /// This implementation's guarantee, derived from
    /// [`is_authenticated`](Aead::is_authenticated).
    #[must_use]
    pub fn strength(&self) -> AeadStrength {
        if self.is_authenticated() {
            AeadStrength::Authenticated
        } else {
            AeadStrength::ConfidentialityOnly
        }
    }
}

#[cfg(test)]
mod tests {

    /// Rule 1: `alg()` reports the identifier the implementation was asked
    /// for. Checked for one member of every family that has an implementation
    /// in the default build.
    #[test]
    fn every_implementation_reports_its_own_identifier() {
        use crate::registry::{Registry as _, StaticRegistry};

        for id in StaticRegistry::implemented_ids() {
            if let Some(d) = StaticRegistry.digest(id) {
                assert_eq!(d.alg(), id, "digest reported the wrong id");
            }
            if let Some(m) = StaticRegistry.mac(id) {
                assert_eq!(m.alg(), id, "mac reported the wrong id");
            }
            if let Some(a) = StaticRegistry.aead(id) {
                assert_eq!(a.alg(), id, "aead reported the wrong id");
            }
            if let Some(s) = StaticRegistry.signer(id) {
                assert_eq!(s.alg(), id, "signer reported the wrong id");
            }
            if let Some(v) = StaticRegistry.verifier(id) {
                assert_eq!(v.alg(), id, "verifier reported the wrong id");
            }
            if let Some(k) = StaticRegistry.kex(id) {
                assert_eq!(k.alg(), id, "kex reported the wrong id");
            }
            if let Some(k) = StaticRegistry.kdf(id) {
                assert_eq!(k.alg(), id, "kdf reported the wrong id");
            }
            if let Some(p) = StaticRegistry.password(id) {
                assert_eq!(p.alg(), id, "password hasher reported the wrong id");
            }
        }
    }
}
