//! Sealed values for the kirino family: an X25519 recipient wrapping a
//! ChaCha20-Poly1305 payload, with its own key text and domain separation.
//!
//! This is the family's replacement for the `age` dependency `kirino-config`
//! carried. At the time of that move the published `age` line (0.12.x) pinned
//! `ml-kem 0.2`, whose `kem 0.3.0-pre.0` requirement collides with the stable
//! `kem 0.3` — so the dependency could not travel through a registry graph at
//! all. `age` 0.13.0 has since moved to `ml-kem 0.3`, which is the same line
//! `kirino-crypto` now depends on for ML-KEM-768, so that collision no longer
//! exists; this crate remains because it is not an `age` implementation. The
//! construction here is the one age's x25519 recipient inspired
//! (ephemeral Diffie-Hellman, HKDF over the shared secret, an AEAD with a
//! zero nonce bound to a fresh ephemeral key per seal), with a domain-separation
//! tag of our own so a ciphertext from one construction is never taken for the
//! other.
//!
//! # Shapes
//!
//! * **Binary seal** ([`seal`] / [`open`]): `ephemeral_pk (32) || ciphertext`.
//!   One recipient, one payload, fresh ephemeral per seal.
//! * **Text envelope** (`kx:v1:` + base64 of the binary seal): what a TOML
//!   value carries. Behind the `base64` feature (on by default).
//! * **Whole file**: the binary seal written as the whole file — the
//!   `<service>.toml.kx` shape. No prefix; the caller picks by extension.
//!
//! # Key text
//!
//! A secret key is bech32 with the human-readable part `KIRINO-SECRET-KEY-1`,
//! its public key `KIRINO-PUBLIC-KEY-1`. Bech32 gives a checksum and an
//! unambiguous prefix, so a pasted key fails loudly on a typo rather than
//! decrypting to garbage.

use std::fmt;

use kirino_crypto::{
    Aead, Kdf, Kex, Registry, StaticRegistry, AEAD_CHACHA20POLY1305, KDF_HKDF_SHA256, KEX_X25519,
};
// Only the test module names a hash (to pin the fixture digests); the import
// lives in the module that uses it, so a non-test build carries no dead one.
#[cfg(test)]
use kirino_crypto::HASH_SHA2_256;
use rand::Rng;
use zeroize::Zeroize;

/// The protocol domain-separation tag, bound into the HKDF info and the AEAD's
/// associated data. A seal produced here can never be opened as an age stanza
/// or vice versa: both the derived key and the tag check differ.
const DOMAIN: &[u8] = b"kirino-envelope v1 x25519+chacha20poly1305";

/// The prefix that marks a text value as a sealed envelope.
pub const ENVELOPE_PREFIX: &str = "kx:v1:";

/// The bech32 human-readable parts for the two key texts.
const SECRET_HRP: &str = "kirino-secret-key-1";
const PUBLIC_HRP: &str = "kirino-public-key-1";

fn hrp(s: &str) -> bech32::Hrp {
    // Both constants are valid HRP strings (lowercase ASCII, <= 83 chars), so
    // this cannot fail; `expect` documents that the constant is the invariant.
    bech32::Hrp::parse(s).expect("constant HRP is valid")
}

/// Errors from sealing, opening, and parsing key text. No variant carries key
/// material or plaintext; [`fmt::Display`] is safe to log.
///
/// # Why `non_exhaustive`
///
/// This enum has six variants and reason to grow (a new construction, a new
/// key-text form, a new base64-era input). Without this attribute every added
/// variant is a **breaking** change: a downstream `match` that spelled out all
/// the arms compiles today and fails with `E0004` the day the seventh arrives.
/// With it, adding a variant is a patch-level event for anyone who wrote the
/// `_ =>` arm this attribute forces them to write.
///
/// The cost is one arm at every call site, paid once. In this family the arm
/// has a natural body: `kirino-config`'s `map_error` already collapses
/// "tampered" and "opened but not UTF-8" into one value-free `Decrypt`, so a
/// future variant defaults to that rather than inventing an oracle.
///
/// Note for this crate's own code: `non_exhaustive` is **not** enforced inside
/// the defining crate — a `match` on `EnvelopeError` written *in* here may omit
/// the `_` arm and still compile. The regression pin therefore lives in
/// `kirino-config`, where the attribute is load-bearing in both directions:
/// with it, an exhaustive `match` there fails with `E0004`; without it, the `_`
/// arm such a match is forced to carry becomes an unreachable pattern, which
/// this workspace denies. See `packages/config/tests/law.rs`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EnvelopeError {
    /// The input is not a well-formed seal (too short, or not one of ours).
    #[error("malformed seal: {0}")]
    Malformed(&'static str),
    /// The AEAD rejected the ciphertext: wrong recipient, tampered, or a
    /// different construction. Deliberately one variant — an opener must not
    /// learn which of those it was.
    #[error("sealed value did not open for this identity")]
    Decrypt,
    /// The key text is not a key we recognise.
    #[error("malformed key text")]
    BadKey,
    /// The payload is not UTF-8 once opened.
    #[error("opened value is not valid UTF-8")]
    NotUtf8,
    /// A base64 layer failed (behind the `base64` feature).
    #[cfg(feature = "base64")]
    #[error("envelope base64 is malformed")]
    Base64,
    /// The file could not be read. The OS error is carried so the caller can
    /// report a read problem (missing, permissions) rather than a decryption
    /// failure — those are different operator actions.
    #[error("sealed file could not be read: {0}")]
    Read(#[from] std::io::Error),
}

/// A secret identity: the X25519 static secret plus its public key.
///
/// Zeroized on drop. [`fmt::Debug`] prints the public key only.
pub struct Identity {
    /// The clamped 32-byte scalar. It is kept as bytes and cleared by this
    /// type's [`Drop`], rather than wrapped in a key type from another crate:
    /// the key agreement itself goes through the `kirino-crypto` facade, which
    /// takes bytes on both sides, and every copy this crate makes on the way
    /// there is cleared too.
    secret: [u8; 32],
    public: [u8; 32],
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl Identity {
    /// A fresh identity.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut bytes);
        Self::from_bytes(bytes)
    }

    /// From the 32-byte X25519 scalar (clamped by the key-agreement
    /// implementation, as RFC 7748 requires).
    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        // The facade's X25519 clamps the same way dalek's `StaticSecret` did,
        // so the public key and every later agreement are unchanged.
        let public: [u8; 32] = x25519()
            .public_key(&bytes)
            .expect("32-byte X25519 scalar")
            .try_into()
            .expect("X25519 public keys are 32 bytes");
        let identity = Self {
            secret: bytes,
            public,
        };
        bytes.zeroize();
        identity
    }

    /// The public key, as the 32 bytes X25519 encodes it in.
    #[must_use]
    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    /// The secret as `KIRINO-SECRET-KEY-1…` text.
    ///
    /// Every intermediate copy of the scalar is cleared before returning:
    /// `to_bytes` hands back a value, and bech32 keeps a heap copy of the
    /// payload it is handed — neither is ours to leave on the stack or in
    /// the allocator (review caught both).
    #[must_use]
    pub fn to_secret_text(&self) -> SecretKeyText {
        let mut payload = self.secret.to_vec();
        let text = bech32::encode::<bech32::Bech32>(hrp(SECRET_HRP), payload.as_slice())
            .expect("valid HRP and payload length");
        payload.zeroize();
        SecretKeyText(text)
    }

    /// Parse a `KIRINO-SECRET-KEY-1…` secret key text.
    pub fn from_secret_text(text: &str) -> Result<Self, EnvelopeError> {
        let (parsed, mut data) = bech32::decode(text.trim()).map_err(|_| EnvelopeError::BadKey)?;
        if parsed != hrp(SECRET_HRP) {
            data.zeroize();
            return Err(EnvelopeError::BadKey);
        }
        // `try_into` on a slice borrows `data`; convert through a checked
        // length first so `data` can be cleared on every exit path.
        let bytes: [u8; 32] = match data.as_slice().try_into() {
            Ok(b) => b,
            Err(_) => {
                data.zeroize();
                return Err(EnvelopeError::BadKey);
            }
        };
        data.zeroize();
        let identity = Self::from_bytes(bytes);
        Ok(identity)
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// A recipient's public key — the half an operator hands out for sealing.
///
/// A `[u8; 32]` is the facade's encoding of an X25519 public key (RFC 7748),
/// so there is no key type to convert to at the boundary.
pub struct Recipient([u8; 32]);

impl Recipient {
    /// From an identity.
    #[must_use]
    pub fn from_identity(identity: &Identity) -> Self {
        Self(identity.public())
    }

    /// The public key as `KIRINO-PUBLIC-KEY-1…` text.
    #[must_use]
    pub fn to_public_text(&self) -> String {
        bech32::encode::<bech32::Bech32>(hrp(PUBLIC_HRP), &self.0)
            .expect("valid HRP and payload length")
    }

    /// Parse a `KIRINO-PUBLIC-KEY-1…` public key text.
    pub fn from_public_text(text: &str) -> Result<Self, EnvelopeError> {
        let (parsed, data) = bech32::decode(text.trim()).map_err(|_| EnvelopeError::BadKey)?;
        if parsed != hrp(PUBLIC_HRP) {
            return Err(EnvelopeError::BadKey);
        }
        let bytes: [u8; 32] = data
            .as_slice()
            .try_into()
            .map_err(|_| EnvelopeError::BadKey)?;
        Ok(Self(bytes))
    }
}

/// A secret key text that refuses to be printed by accident.
pub struct SecretKeyText(String);

impl SecretKeyText {
    /// The text, for writing to a 0600 file. The caller holds the exposure.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// The text is cleared on drop. `String`'s `Zeroize` zeroes the bytes and
/// truncates, which is the most a heap string allows (the allocator may have
/// moved it; the crate cannot follow). An operator writes the text to a 0600
/// file and drops the handle — the file is the secret's real home.
impl SecretKeyText {
    /// Clear the text in place. `Drop` calls this; a test calls it directly so
    /// the wipe can be read back while the value is still alive.
    fn wipe(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretKeyText {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl fmt::Debug for SecretKeyText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKeyText(<redacted>)")
    }
}

impl fmt::Display for SecretKeyText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKeyText(<redacted>)")
    }
}

/// The length of the ephemeral public key prefixed to every seal.
const EPHEMERAL_LEN: usize = 32;

// --- the three algorithms, reached through the facade ----------------------
//
// Every primitive this crate uses is named by identifier and asked for from
// the registry, so the construction below reads as "KEX, then KDF, then AEAD"
// rather than "whatever `x25519-dalek` / `hkdf` / `chacha20poly1305` happen to
// call their types". A lookup cannot miss in a build with the facade's
// `classic` feature — the only build this crate declares — so the `expect`
// messages are statements about the dependency graph, not about input.

fn x25519() -> &'static dyn Kex {
    StaticRegistry
        .kex(KEX_X25519)
        .expect("kirino-envelope depends on kirino-crypto's classic family")
}

fn hkdf_sha256() -> &'static dyn Kdf {
    StaticRegistry
        .kdf(KDF_HKDF_SHA256)
        .expect("kirino-envelope depends on kirino-crypto's classic family")
}

fn chacha20poly1305() -> &'static dyn Aead {
    StaticRegistry
        .aead(AEAD_CHACHA20POLY1305)
        .expect("kirino-envelope depends on kirino-crypto's classic family")
}

/// The AEAD key length, as the AEAD itself reports it.
fn key_len() -> usize {
    chacha20poly1305().key_len()
}

/// The all-zero nonce: safe because the key is fresh per seal, since every
/// seal draws a new ephemeral and therefore a new ECDH secret.
fn zero_nonce() -> Vec<u8> {
    vec![0u8; chacha20poly1305().nonce_len()]
}

/// Derive the AEAD key: HKDF-SHA256 with no salt over the X25519 shared
/// secret, bound to `DOMAIN || public_key`.
///
/// Every one of those three inputs is what it was before the move onto the
/// facade, because the bytes of an existing seal depend on them. Which public
/// key it is, though, differs by SIDE, and that difference is what the golden
/// fixtures caught: the seal passes the ephemeral key it just generated, the
/// open passes the ephemeral key it read off the wire. For a well-formed seal
/// those are the same 32 bytes, so the two sides agree — but only when each
/// side passes the key its own half of the protocol actually has. A version
/// that passed the recipient's key on one side and the ephemeral on the other
/// derives two different keys and nothing opens.
fn derive_key(shared: &[u8], public_key: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    let mut info = Vec::with_capacity(DOMAIN.len() + EPHEMERAL_LEN);
    info.extend_from_slice(DOMAIN);
    info.extend_from_slice(public_key);
    let mut key = hkdf_sha256()
        .derive(key_len(), None, shared, &info)
        .map_err(|_| EnvelopeError::Malformed("hkdf expand"))?;
    // The derivations return an owned `Vec`; clearing the copy the caller is
    // done with is this crate's choice to make, not the facade's.
    let copy = key.clone();
    // This scratch copy's wipe is NOT pinned, for the reason `generate`'s
    // documented in `kirino-crypto`: the buffer is a local that is gone by the
    // time a test could look, and reading the returned frame would take
    // `unsafe`. What IS pinned is `SecretKeyText`'s wipe, whose buffer a test
    // can read while the value is alive.
    key.zeroize();
    Ok(copy)
}

/// Seal `plaintext` to `recipient`: `ephemeral_pk || ciphertext`.
///
/// A fresh ephemeral key per call means the AEAD's all-zero nonce is bound to
/// a key that is never reused — the construction age's x25519 recipient uses,
/// and the reason no nonce needs to be transmitted.
pub fn seal(plaintext: &[u8], recipient: &Recipient) -> Result<Vec<u8>, EnvelopeError> {
    let (mut secret, ephemeral_pk) = x25519()
        .generate()
        .map_err(|_| EnvelopeError::Malformed("ephemeral key generation"))?;
    let sealed = seal_with_secret(plaintext, recipient, &secret, &ephemeral_pk);
    secret.zeroize();
    sealed
}

/// Seal with a caller-chosen ephemeral secret (the X25519 scalar).
///
/// Split out of [`seal`] so the golden fixtures can pin bytes: a seal is a
/// function of `(plaintext, recipient, ephemeral)` and nothing else, so a
/// scalar drawn from a constant reproduces a seal exactly. `rand`'s generator
/// is the only thing [`seal`] adds on top — the same way `seal` draws its
/// bytes. Clamping happens inside the facade, so the public key derived here
/// is exactly the one a production seal would derive from these bytes.
///
/// Test-only — a production caller must never pick its own ephemeral, because
/// the whole construction rests on it being fresh per seal and never reused.
#[cfg(test)]
pub(crate) fn seal_with_ephemeral(
    plaintext: &[u8],
    recipient: &Recipient,
    ephemeral_seed: [u8; 32],
) -> Result<Vec<u8>, EnvelopeError> {
    // The ephemeral reaches the seal through the facade's `generate_with` —
    // the same generation step `generate` performs, with the draw replaced by
    // a seeded generator over this fixture's seed. That is what makes this a
    // golden fixture rather than a second construction: clamping, the
    // public-key derivation and the rest of the seal are the production code's.
    //
    // `Xoshiro256PlusPlus` is named explicitly rather than `StdRng`: `rand`
    // reserves the right to change `StdRng`'s algorithm, and a fixture has to
    // survive a dependency bump.
    use rand::SeedableRng as _;

    /// A seeded generator wrapped so the facade's KEX will draw from it.
    struct FixtureRng(rand::rngs::Xoshiro256PlusPlus);

    impl rand::TryRng for FixtureRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            rand::TryRng::try_next_u32(&mut self.0)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            rand::TryRng::try_next_u64(&mut self.0)
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            rand::TryRng::try_fill_bytes(&mut self.0, dst)
        }
    }

    // Declared explicitly: `rand_core 0.10` blankets `TryCryptoRng` over
    // `DerefMut` only, so an infallible `TryRng` does not inherit it.
    impl rand::TryCryptoRng for FixtureRng {}

    let mut rng = FixtureRng(rand::rngs::Xoshiro256PlusPlus::from_seed(ephemeral_seed));
    let (mut secret, ephemeral_pk) = x25519()
        .generate_with(&mut rng)
        .map_err(|_| EnvelopeError::Malformed("ephemeral key generation"))?;
    let sealed = seal_with_secret(plaintext, recipient, &secret, &ephemeral_pk);
    secret.zeroize();
    sealed
}

/// The seal side: agree on the ephemeral secret, derive against the ephemeral
/// public key that is about to go on the wire, encrypt, prefix.
fn seal_with_secret(
    plaintext: &[u8],
    recipient: &Recipient,
    ephemeral_secret: &[u8],
    ephemeral_pk: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    let mut shared = x25519()
        .agree(ephemeral_secret, &recipient.0)
        .map_err(|_| EnvelopeError::Malformed("x25519 agreement"))?;
    let derived = derive_key(&shared, ephemeral_pk);
    shared.zeroize();
    let mut key = derived?;
    let ciphertext = chacha20poly1305().seal(&key, &zero_nonce(), DOMAIN, plaintext);
    key.zeroize();
    let ciphertext = ciphertext.map_err(|_| EnvelopeError::Malformed("aead encrypt"))?;
    let mut out = Vec::with_capacity(EPHEMERAL_LEN + ciphertext.len());
    out.extend_from_slice(ephemeral_pk);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open a binary seal made by [`seal`].
pub fn open(sealed: &[u8], identity: &Identity) -> Result<Vec<u8>, EnvelopeError> {
    if sealed.len() <= EPHEMERAL_LEN {
        return Err(EnvelopeError::Malformed("shorter than the ephemeral key"));
    }
    let (ephemeral_pk, ciphertext) = sealed.split_at(EPHEMERAL_LEN);
    let mut shared = x25519()
        .agree(&identity.secret, ephemeral_pk)
        .map_err(|_| EnvelopeError::Decrypt)?;
    // The open side derives against the SAME key — the ephemeral one, read
    // off the wire — because it is the only public key both halves hold.
    let derived = derive_key(&shared, ephemeral_pk);
    shared.zeroize();
    let mut key = derived?;
    let opened = chacha20poly1305().open(&key, &zero_nonce(), DOMAIN, ciphertext);
    key.zeroize();
    opened.map_err(|_| EnvelopeError::Decrypt)
}

#[cfg(feature = "base64")]
mod text {
    use super::*;
    use base64::Engine as _;

    /// Whether a raw configuration value is sealed.
    #[must_use]
    pub fn is_sealed(raw: &str) -> bool {
        raw.trim_start().starts_with(ENVELOPE_PREFIX)
    }

    /// Seal a UTF-8 value to the `kx:v1:` text envelope.
    pub fn seal_text(plaintext: &str, recipient: &Recipient) -> Result<String, EnvelopeError> {
        let binary = seal(plaintext.as_bytes(), recipient)?;
        Ok(seal_text_of(&binary))
    }

    /// The `kx:v1:` text form of an already-sealed binary.
    #[must_use]
    pub fn seal_text_of(binary: &[u8]) -> String {
        format!(
            "{ENVELOPE_PREFIX}{}",
            base64::engine::general_purpose::STANDARD.encode(binary)
        )
    }

    /// Open a `kx:v1:` text envelope. A version other than `v1` is
    /// [`EnvelopeError::Malformed`]; anything without the prefix is too.
    pub fn open_text(raw: &str, identity: &Identity) -> Result<String, EnvelopeError> {
        let trimmed = raw.trim();
        let payload = trimmed
            .strip_prefix(ENVELOPE_PREFIX)
            .ok_or(EnvelopeError::Malformed("missing kx:v1: prefix"))?;
        let binary = base64::engine::general_purpose::STANDARD
            .decode(payload)
            .map_err(|_| EnvelopeError::Base64)?;
        let plain = open(&binary, identity)?;
        String::from_utf8(plain).map_err(|_| EnvelopeError::NotUtf8)
    }
}

#[cfg(feature = "base64")]
pub use text::{is_sealed, open_text, seal_text};

/// The `kx:v1:` text form of an already-sealed binary.
///
/// The same formatting [`seal_text`] applies, split out so the golden fixtures
/// can pin the text off a deterministic seal. Public for the same reason:
/// the text shape is the family's wire format (kirino-config stores it in a
/// TOML value), not an internal detail of one function.
#[cfg(feature = "base64")]
#[must_use]
pub fn seal_text_of(binary: &[u8]) -> String {
    text::seal_text_of(binary)
}

/// Read a whole file that is a binary seal (the `<service>.toml.kx` shape).
pub fn open_file(path: &std::path::Path, identity: &Identity) -> Result<Vec<u8>, EnvelopeError> {
    let bytes = std::fs::read(path)?;
    open(&bytes, identity)
}

#[cfg(test)]
mod tests {
    //! Every security property here is an executed assertion, and each one
    //! names the mutation that turns it red:
    //! MUT:domain-info-dropped · MUT:domain-aad-dropped ·
    //! MUT:zeroize-feature-dropped · MUT:escape-guard-removed.
    //! A test whose mutation survives is not a test — that was the review's
    //! first finding, and it is why the domain separation is pinned twice.
    use super::*;

    fn id() -> Identity {
        Identity::generate()
    }

    /// The residual copy of the scalar must not survive `Identity::drop`,
    /// and this asserts it by READING THE MEMORY, not by describing it: the
    /// identity is boxed, dropped in place, and the allocation is then read
    /// back through the same pointer before it is freed. Without the
    /// `Drop for Identity` impl the scalar is still there and this fails.
    ///
    /// MUT:identity-zeroize-removed — the mutant that emptied `Drop`'s body
    /// left the old version of this test GREEN (measured), which is exactly
    /// why it now looks at the bytes.
    ///
    /// # Safety
    ///
    /// `Box::into_raw` followed by `drop_in_place` leaves the allocation
    /// uninitialised as far as Rust is concerned; reading `[u8; 32]` from it
    /// is not UB for the bytes themselves (a `u8` slice has no validity
    /// requirement, and the memory is still ours — it is freed only in
    /// `from_raw`). This crate is not `forbid(unsafe_code)`; the facade's
    /// guarantee is untouched (it is the crate that carries that attribute).
    /// The unsafe block is why this test is marked `unsafe_op_in_unsafe_fn`-
    /// clean with an explicit safety comment instead of relying on reading.
    #[test]
    fn the_residual_scalar_is_cleared_when_the_identity_drops() {
        let dropped: *mut [u8; 32] = {
            let identity = Box::new(golden_identity());
            assert_ne!(identity.secret, [0u8; 32], "the fixture scalar is not zero");
            let raw = Box::into_raw(identity);
            // SAFETY: `raw` came from `Box::into_raw` just above and is not
            // used as a `Box` again before it is freed at the end of this
            // block; dropping in place runs `Identity`'s own `Drop`.
            unsafe {
                let scalar = std::ptr::addr_of_mut!((*raw).secret);
                std::ptr::drop_in_place(raw);
                scalar
            }
        };
        // SAFETY: same allocation as above, still owned here; every byte was
        // written by `Drop` (zeroize writes through the same pointer).
        let residual = unsafe { std::ptr::read(dropped) };
        // SAFETY: the allocation was made by `Box::new(Identity)`; freeing it
        // through the original pointer is the matching `from_raw`.
        unsafe {
            let _ = Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                dropped as *mut u8,
                std::mem::size_of::<Identity>(),
            ) as *mut Identity);
        }
        assert_eq!(
            residual, [0u8; 32],
            "Identity::drop must zeroize the residual scalar"
        );
    }

    /// The `kx:v1:` wire format, pinned byte for byte.
    ///
    /// Each entry is a [`Golden`]. A seal is a function of `(payload, recipient,
    /// ephemeral)` and nothing else, so these bytes are reproducible by any
    /// implementation of the construction — which is the point: this crate is
    /// moving onto the `kirino-crypto` facade, and the migration must not
    /// change one byte of what is already on disk in a deployed
    /// `*.toml.kx` / `kx:v1:` value.
    ///
    /// The `cross` column is the group's ordinal, kept in the row so a
    /// future extension that folds it into the derivation input has it
    /// pinned. The payload lengths cover the three shapes an AEAD cares
    /// about: a short payload (one block), the empty payload (tag only), and
    /// a payload spanning several cipher blocks.
    ///
    /// The digest is SHA-256 rather than a hand-copy of the whole seal: the
    /// fixture stays readable, and a single flipped bit in any of the 48-128
    /// seal bytes still fails the comparison.
    /// One pinned row: name, ordinal, ephemeral seed, payload, digest of the
    /// binary seal, and the `kx:v1:` text.
    struct Golden {
        name: &'static str,
        cross: u8,
        seed: [u8; 32],
        payload: &'static [u8],
        sha256: &'static str,
        text: &'static str,
    }

    const GOLDEN: [Golden; 3] = [
        Golden {
            name: "short",
            cross: 0,
            seed: [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf
            ],
            payload: b"hunter2",
            sha256: "d8414fe16117f8228aad30a7a79950bc850bb01332187274d24110955e301a50",
            text: "kx:v1:AbPHkBoiIWKYnalBzhpR0edDxEMmmnpeZPDpm0Yzq0JlCIlsbopiADauflK+UL6oAuGfm5VElg==",
        },
        Golden {
            name: "empty",
            cross: 0,
            seed: [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf
            ],
            payload: b"",
            sha256: "d2fcba49ffc21a4d7cc0100f82387eb30eda750cf3ee4ada9b0fd0433d08e047",
            text: "kx:v1:AbPHkBoiIWKYnalBzhpR0edDxEMmmnpeZPDpm0Yzq0Kln/Hur2r7yAti7G7UwebM",
        },
        Golden {
            name: "cross-block",
            cross: 0,
            seed: [
                0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf
            ],
            payload: b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20\x21\x22\x23\x24\x25\x26\x27\x28\x29\x2a\x2b\x2c\x2d\x2e\x2f\x30\x31\x32\x33\x34\x35\x36\x37\x38\x39\x3a\x3b\x3c\x3d\x3e\x3f\x40\x41\x42\x43\x44\x45\x46\x47\x48\x49\x4a\x4b\x4c\x4d\x4e\x4f",
            sha256: "e0573e1aadccab00d980b43bfc96ffb1c3e4b46c005ec4193411fe413c6d4bb6",
            text: "kx:v1:AbPHkBoiIWKYnalBzhpR0edDxEMmmnpeZPDpm0Yzq0INfOUbD/1WrAxx303J4p45Ob8viiXQ/Z9ITU81q9LWRwipsy2V5bsBp8iyGi43grRNlLbb8M/nphFo6xZogK9hw0fLr3i3MjnWPNXe1mTOxU3OehZjCur635K4sLrRWlE=",
        },
    ];

    /// The fixture identity: scalar `00 01 02 … 1f`.
    ///
    /// The scalar is passed BY VALUE on purpose: `Identity::from_bytes` clears
    /// the array it was handed, which is the caller's copy — a shared constant
    /// would be zeroed by the first call.
    fn golden_identity() -> Identity {
        let scalar: [u8; 32] = core::array::from_fn(|i| i as u8);
        Identity::from_bytes(scalar)
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest: &dyn kirino_crypto::Digest = StaticRegistry
            .digest(HASH_SHA2_256)
            .expect("classic family");
        digest
            .digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The seal bytes, the digest over them, and the `kx:v1:` text must all
    /// still match after the move onto the facade.
    #[test]
    fn the_kx_v1_bytes_are_pinned() {
        let id = golden_identity();
        let recipient = Recipient::from_identity(&id);
        for row in GOLDEN {
            let Golden {
                name,
                cross,
                seed,
                payload,
                sha256: want_sha,
                text: want_text,
            } = row;
            assert_eq!(
                cross, 0,
                "{name}: fixture input, kept beside the seed it mirrors"
            );
            let sealed = seal_with_ephemeral(payload, &recipient, seed).expect("seal");
            assert_eq!(
                sha256_hex(&sealed),
                want_sha,
                "{name}: the binary seal changed - kx:v1: on disk would no longer open"
            );
            // The bytes really do open, to the payload they were made for.
            assert_eq!(open(&sealed, &id).expect("open"), payload, "{name}");
            // ...and their text form is unchanged, both directions (the text
            // layer is behind `base64`, which this crate may be built without).
            #[cfg(feature = "base64")]
            {
                assert_eq!(
                    seal_text_of(&sealed),
                    want_text,
                    "{name}: the kx:v1: text changed"
                );
                let opened = open_text(want_text, &id).expect("open_text");
                assert_eq!(opened.as_bytes(), payload, "{name}: text round trip");
            }
            // `text` is only read under the gate above; silence the unused
            // binding in a build without the text layer.
            #[cfg(not(feature = "base64"))]
            let _ = want_text;
        }
    }

    /// The fixtures must distinguish recipients: the SAME fixture ciphertext
    /// opened by any other identity is a decryption failure, not merely
    /// different plaintext. Without this, a key-derivation bug that ignored
    /// the recipient entirely would still pass the byte pin above.
    #[test]
    fn the_golden_seals_do_not_open_for_another_identity() {
        let Golden {
            seed,
            payload,
            sha256: sha,
            text,
            ..
        } = GOLDEN[0];
        let sealed =
            seal_with_ephemeral(payload, &Recipient::from_identity(&golden_identity()), seed)
                .expect("seal");
        assert_eq!(sha256_hex(&sealed), sha);
        let stranger = Identity::generate();
        assert_ne!(stranger.public(), golden_identity().public());
        assert!(matches!(
            open(&sealed, &stranger),
            Err(EnvelopeError::Decrypt)
        ));
        #[cfg(feature = "base64")]
        assert!(matches!(
            open_text(text, &stranger),
            Err(EnvelopeError::Decrypt)
        ));
        // `text` is only read under the gate above.
        #[cfg(not(feature = "base64"))]
        let _ = text;
    }

    #[test]
    fn a_binary_seal_round_trips() {
        let id = id();
        let sealed = seal(b"hunter2", &Recipient::from_identity(&id)).expect("seal");
        assert_eq!(open(&sealed, &id).expect("open"), b"hunter2");
    }

    #[test]
    fn the_ephemeral_key_differs_per_seal_so_nonces_never_repeat() {
        let id = id();
        let r = Recipient::from_identity(&id);
        let a = seal(b"same", &r).expect("seal");
        let b = seal(b"same", &r).expect("seal");
        assert_ne!(
            &a[..EPHEMERAL_LEN],
            &b[..EPHEMERAL_LEN],
            "fresh ephemeral per seal"
        );
        assert_ne!(a, b, "the ciphertext differs even for equal plaintext");
    }

    /// The wrong identity must fail — and fail with the ONE variant that does
    /// not say why, so an opener learns nothing about the recipient.
    #[test]
    fn a_wrong_identity_fails_opaquely() {
        let sealed = seal(b"hunter2", &Recipient::from_identity(&id())).expect("seal");
        let err = open(&sealed, &id()).expect_err("wrong key");
        assert!(matches!(err, EnvelopeError::Decrypt));
        assert!(!err.to_string().contains("hunter2"));
    }

    #[test]
    fn a_tampered_ciphertext_fails() {
        let id = id();
        let mut sealed = seal(b"hunter2", &Recipient::from_identity(&id)).expect("seal");
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(matches!(open(&sealed, &id), Err(EnvelopeError::Decrypt)));
    }

    #[test]
    fn a_tampered_ephemeral_key_fails() {
        let id = id();
        let mut sealed = seal(b"hunter2", &Recipient::from_identity(&id)).expect("seal");
        sealed[0] ^= 0x01;
        assert!(open(&sealed, &id).is_err());
    }

    #[test]
    fn a_truncated_seal_is_malformed_not_a_panic() {
        let id = id();
        assert!(matches!(
            open(&[0u8; 32], &id),
            Err(EnvelopeError::Malformed(_))
        ));
        assert!(open(&[], &id).is_err());
    }

    /// A fresh ephemeral, as `(secret, public)`: what a genuine seal starts
    /// from, so the helpers below differ only in the one binding they drop.
    fn fresh_ephemeral() -> (Vec<u8>, Vec<u8>) {
        x25519().generate().expect("ephemeral")
    }

    /// Seal with our shape but WITHOUT the domain tag in the HKDF info,
    /// keeping the AAD exactly ours — so the ONLY difference from a genuine
    /// seal is the info binding.
    fn seal_without_info_binding(plaintext: &[u8], recipient: &Recipient) -> Vec<u8> {
        let (mut secret, ephemeral_pk) = fresh_ephemeral();
        let mut shared = x25519().agree(&secret, &recipient.0).expect("agreement");
        secret.zeroize();
        let key = hkdf_sha256()
            .derive(key_len(), None, &shared, &ephemeral_pk)
            .expect("derive");
        shared.zeroize();
        let ct = chacha20poly1305()
            .seal(&key, &zero_nonce(), DOMAIN, plaintext)
            .expect("encrypt");
        let mut out = ephemeral_pk;
        out.extend_from_slice(&ct);
        out
    }

    /// Seal with our shape but WITHOUT the domain tag in the AAD, keeping the
    /// info exactly ours — isolates the AAD half.
    fn seal_without_aad_binding(plaintext: &[u8], recipient: &Recipient) -> Vec<u8> {
        let (mut secret, ephemeral_pk) = fresh_ephemeral();
        let mut shared = x25519().agree(&secret, &recipient.0).expect("agreement");
        secret.zeroize();
        let mut info = Vec::with_capacity(DOMAIN.len() + EPHEMERAL_LEN);
        info.extend_from_slice(DOMAIN);
        info.extend_from_slice(&ephemeral_pk);
        let key = hkdf_sha256()
            .derive(key_len(), None, &shared, &info)
            .expect("derive");
        shared.zeroize();
        let ct = chacha20poly1305()
            .seal(&key, &zero_nonce(), b"", plaintext)
            .expect("encrypt");
        let mut out = ephemeral_pk;
        out.extend_from_slice(&ct);
        out
    }

    /// A ciphertext from another construction cannot be read as ours. The
    /// domain tag is in BOTH the HKDF info and the AEAD's associated data, and
    /// each half is pinned on its own: the first cut of this test varied both
    /// at once, and removing DOMAIN from the info left the whole suite green
    /// (measured in review). Each helper changes exactly one thing.
    #[test]
    fn a_seal_without_the_info_binding_is_rejected() {
        let id = id();
        let foreign = seal_without_info_binding(b"x", &Recipient::from_identity(&id));
        assert!(matches!(open(&foreign, &id), Err(EnvelopeError::Decrypt)));
    }

    #[test]
    fn a_seal_without_the_aad_binding_is_rejected() {
        let id = id();
        let foreign = seal_without_aad_binding(b"x", &Recipient::from_identity(&id));
        assert!(matches!(open(&foreign, &id), Err(EnvelopeError::Decrypt)));
    }

    #[test]
    fn key_text_round_trips_and_rejects_other_hrps() {
        let id = id();
        let text = id.to_secret_text();
        assert!(text.expose().starts_with("kirino-secret-key-1"));
        let back = Identity::from_secret_text(text.expose()).expect("parse");
        assert_eq!(back.public(), id.public());

        let pub_text = Recipient::from_identity(&id).to_public_text();
        assert!(pub_text.starts_with("kirino-public-key-1"));
        Recipient::from_public_text(&pub_text).expect("public parses");
        assert!(matches!(
            Identity::from_secret_text(&pub_text),
            Err(EnvelopeError::BadKey)
        ));
        assert!(matches!(
            Identity::from_secret_text("not-a-key"),
            Err(EnvelopeError::BadKey)
        ));
    }

    /// Clearing the intermediate copies must not touch the identity: the
    /// secret text still round-trips and the identity still opens seals made
    /// before the text was rendered (guards against a future edit zeroizing
    /// `self.secret` by mistake).
    #[test]
    fn rendering_the_secret_text_leaves_the_identity_intact() {
        let id = id();
        let before = seal(b"still-me", &Recipient::from_identity(&id)).expect("seal");
        let text = id.to_secret_text();
        let _printed = format!("{text:?}");
        drop(text);
        assert_eq!(open(&before, &id).expect("opens after render"), b"still-me");
        let again = id.to_secret_text();
        let reparsed = Identity::from_secret_text(again.expose()).expect("reparse");
        assert_eq!(reparsed.public(), id.public());
    }

    #[test]
    fn debug_and_display_never_carry_the_secret() {
        let id = id();
        let text = id.to_secret_text();
        let printed = format!("{text:?} {text} {id:?}");
        assert!(!printed.contains(text.expose()), "{printed}");
        assert!(printed.contains("<redacted>"));
    }

    #[cfg(feature = "base64")]
    #[test]
    fn a_text_envelope_round_trips_and_reports_a_foreign_version() {
        let id = id();
        let sealed = seal_text("hunter2", &Recipient::from_identity(&id)).expect("seal");
        assert!(is_sealed(&sealed));
        assert!(sealed.starts_with("kx:v1:"));
        assert!(!sealed.contains("hunter2"));
        assert_eq!(open_text(&sealed, &id).expect("open"), "hunter2");

        assert!(matches!(
            open_text("kx:v9:AAAA", &id),
            Err(EnvelopeError::Malformed(_))
        ));
        assert!(matches!(
            open_text("plain", &id),
            Err(EnvelopeError::Malformed(_))
        ));
        assert!(!is_sealed("127.0.0.1:8080"));
    }

    #[cfg(feature = "base64")]
    #[test]
    fn a_damaged_text_envelope_fails_closed() {
        let id = id();
        let sealed = seal_text("hunter2", &Recipient::from_identity(&id)).expect("seal");
        let mut chars: Vec<u8> = sealed.into_bytes();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == b'A' { b'B' } else { b'A' };
        let damaged = String::from_utf8(chars).expect("utf8");
        assert!(open_text(&damaged, &id).is_err());
    }

    #[test]
    fn a_whole_file_opens() {
        let id = id();
        let sealed = seal(b"file body", &Recipient::from_identity(&id)).expect("seal");
        let dir = std::env::temp_dir().join("kirino-envelope-file");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("service.toml.kx");
        std::fs::write(&path, &sealed).expect("write");
        assert_eq!(open_file(&path, &id).expect("open"), b"file body");
        assert!(open_file(&dir.join("absent"), &id).is_err());
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    /// A secret-key text is wiped before it goes, and the wipe is readable:
    /// `SecretKeyText` owns a heap `String`, so a test in this module calls the
    /// wipe and reads the bytes back while the value is alive.
    ///
    /// MUT:secret-text-skips-the-wipe - make `wipe` a no-op and this reads the
    /// original bytes back.
    #[test]
    fn the_secret_text_wipe_zeroes_the_bytes() {
        let identity = Identity::from_bytes([0xA5u8; 32]);
        let mut text = identity.to_secret_text();
        assert!(text.expose().starts_with("kirino-secret-key-1"));
        text.wipe();
        assert!(
            text.0.as_bytes().iter().all(|b| *b == 0),
            "the wipe must clear the bytes: {:x?}",
            text.0.as_bytes()
        );
    }

    /// `{:?}` and `{}` on a secret-key text are exactly the redacted shape, in
    /// both forms a formatter might take — a `Debug` that leaked the text in
    /// the alternate form would pass a probe that only reads the inline one.
    ///
    /// MUT:redaction-leaks-the-text - write the text into the render and this
    /// goes red.
    #[test]
    fn secret_text_renders_as_redacted_in_both_forms() {
        let identity = Identity::from_bytes([0xA5u8; 32]);
        let text = identity.to_secret_text();
        assert_eq!(format!("{text:?}"), "SecretKeyText(<redacted>)");
        assert_eq!(format!("{text:#?}"), "SecretKeyText(<redacted>)");
        assert_eq!(format!("{text}"), "SecretKeyText(<redacted>)");
    }

    /// An identity's render shows the public key and nothing else: the secret
    /// scalar must not appear, in either formatter form. The identity here is
    /// built from a recognisable scalar so the probes have something to find.
    ///
    /// MUT:identity-debug-leaks-the-scalar - add `.field("secret", …)` to the
    /// `Debug` impl and this goes red.
    #[test]
    fn identity_debug_shows_the_public_key_only() {
        // `from_bytes` clamps the scalar, so the render probe looks for the
        // public key shape rather than the raw input bytes.
        let identity = Identity::from_bytes([0xA5u8; 32]);
        let rendered = format!("{identity:?}").to_ascii_lowercase();
        assert!(
            rendered.starts_with("identity { public: ["),
            "the render names the public key first: {rendered}"
        );
        assert!(
            rendered.ends_with("], .. }") || rendered.ends_with("], ..}"),
            "the render stops after the public key: {rendered}"
        );
        assert!(
            !rendered.contains("secret"),
            "the render never names the secret: {rendered}"
        );
        let alternate = format!("{identity:#?}").to_ascii_lowercase();
        assert!(
            !alternate.contains("secret"),
            "the alternate render never names the secret: {alternate}"
        );
    }
}
