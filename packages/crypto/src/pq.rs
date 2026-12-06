//! Post-quantum algorithms.
//!
//! One implementation lives here: **ML-DSA-65** (FIPS 204), the signature
//! scheme `kirino-session` already uses for its RFC 9964 token profile. The
//! ML-KEM identifiers stay declared-but-unimplemented — see the note at the end
//! of this file.
//!
//! # Bytes on the wire, not `ml_dsa` types
//!
//! Nothing in this module's public surface names an `ml_dsa` type. A signing key
//! is the 32-byte FIPS 204 seed (`ML-DSA.KeyGen` takes exactly that), a public
//! key is the 1952-byte `pkEncode` output, and a signature is the 3309-byte
//! `sigEncode` output. A consumer that only wants to sign and verify adds no
//! dependency, which is the point of the facade: this crate is where the choice
//! of post-quantum crate is allowed to change without touching callers.
//!
//! # Which variant of `ML-DSA.Sign`
//!
//! FIPS 204 permits two: the *hedged* form (a fresh 32-byte `rnd` per
//! signature) and the *deterministic* form (`rnd` all zero). Both produce
//! signatures that verify identically, so the choice is not a wire-format
//! decision — it is a decision about failure modes. Hedged signing spends
//! freshness on protecting against a nonce repeat; deterministic signing makes
//! the bytes reproducible.
//!
//! * [`Signer::sign`] uses the **hedged** form, because the worst case of a
//!   broken RNG there is a signature that fails to verify.
//! * [`MlDsa65Signer::sign_deterministic`] is the deterministic form, for
//!   fixtures and stored vectors that have to be recomputable.
//!
//! Both use the empty FIPS 204 context string (`⟨ctx⟩` = empty), which is what
//! RFC 9964 requires for the `ML-DSA-65` JOSE algorithm and therefore what
//! `kirino-session` puts on the wire. The two crates interoperate in both
//! directions; the `pq` integration tests check that byte for byte.
//!
//! # Keyless in the registry, keyed at the call site
//!
//! [`Signer`] is `Send + Sync` and the registry hands out a shared borrow, so a
//! registry-resident signer would have to carry one key for the whole process.
//! This crate does not do that — the same reason `classic::Ed25519Signer` makes
//! `Signer::sign` return [`Error::Unsupported`]. There are three ways in:
//!
//! * `StaticRegistry.signer(SIG_ML_DSA_65)` / `.verifier(..)` return
//!   [`MlDsa65Keyless`]: the identifier resolves, `alg`/`sig_len`/`sig_encoding`
//!   answer, and the two key-requiring calls say
//!   [`Error::Unsupported`] instead of pretending.
//! * [`MlDsa65Signer::from_seed`] / [`MlDsa65Verifier::from_public_key`] build
//!   a keyed object that implements the trait fully.
//! * [`signer`] / [`verifier`] are the registry-shaped doors that go straight
//!   to the keyed constructors, for a caller holding an [`AlgId`] from
//!   configuration.
//!
//! # What leaves the signer
//!
//! [`MlDsa65Signer::to_seed`] returns the seed in a `Zeroizing` wrapper, not a
//! plain array: a plain array would be a by-value copy that outlives the
//! signer's `Drop` and stays readable on the caller's stack. The wrapper
//! clears itself when the caller is done with it. [`Signer::public_key`] is a
//! public key and needs no such care.
//!
//! ```
//! # #[cfg(feature = "pq")] {
//! use kirino_crypto::{pq, registry::pq_slots, Signer as _, Verifier as _, SIG_ML_DSA_65};
//!
//! assert!(pq_slots::is_implemented(SIG_ML_DSA_65));
//! let signer = pq::signer(SIG_ML_DSA_65)
//!     .expect("compiled in")
//!     .signer_from_seed(&[7u8; 32])
//!     .expect("32-byte seed");
//! let signature = signer.sign(b"hello").unwrap();
//! let verifier = pq::verifier(SIG_ML_DSA_65)
//!     .expect("compiled in")
//!     .verifier_from_public_key(&signer.encoded_public_key())
//!     .unwrap();
//! verifier.verify(b"hello", &signature).unwrap();
//! # }
//! ```

use ml_dsa::MlDsa65;
use zeroize::Zeroize;

use crate::{
    alg::{AlgId, Error, Result, SigEncoding, Signer, Verifier, SIG_ML_DSA_65},
    random,
};

/// Length of an ML-DSA-65 signing seed (`xi` in FIPS 204 Algorithm 1).
pub const SEED_LEN: usize = 32;
/// Length of an ML-DSA-65 encoded public key (`pkEncode`, FIPS 204 Algorithm 22).
pub const PUBLIC_KEY_LEN: usize = 1952;
/// Length of an ML-DSA-65 encoded signature (`sigEncode`, FIPS 204 Algorithm 26).
pub const SIGNATURE_LEN: usize = 3309;

/// ML-DSA-65 (FIPS 204, security category 3): sign and verify.
///
/// Holds a signing key derived from a 32-byte seed. Build one with
/// [`from_seed`](Self::from_seed) or [`generate`](Self::generate); the registry
/// cannot hand out a keyed object, see the module note "Keyless in the registry,
/// keyed at the call site".
pub struct MlDsa65Signer {
    /// The seed rather than the expanded key: 32 bytes to wipe instead of
    /// several kilobytes, and it round-trips through
    /// [`to_seed`](Self::to_seed) losslessly.
    seed: [u8; SEED_LEN],
    signing: ml_dsa::SigningKey<MlDsa65>,
}

impl MlDsa65Signer {
    /// Build a signer from the 32-byte seed `xi`.
    ///
    /// This is the seed `ML-DSA.KeyGen` consumes — the same bytes
    /// `kirino-session` takes through `with_mldsa65_signing_seed`, so a profile
    /// can move between the two without re-keying.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] when `seed` is not [`SEED_LEN`] bytes.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let seed: [u8; SEED_LEN] = seed
            .try_into()
            .map_err(|_| Error::length("ML-DSA-65 seed", SEED_LEN, seed.len()))?;
        Ok(Self {
            signing: ml_dsa::SigningKey::from_seed(&seed.into()),
            seed,
        })
    }

    /// Generate a fresh key pair from the OS CSPRNG.
    ///
    /// The scratch seed is zeroed on the way out. That wipe is NOT pinned, and
    /// unlike [`Drop`]'s here it cannot be: `Drop` zeroes a field of a value
    /// still owned by the caller, so a test reads it back through the field
    /// (`the_seed_wipe_zeroes_it`) - this one zeroes a local that no longer
    /// exists once the function returns, and reading the returned stack frame
    /// would take `unsafe`. What IS pinned is that the seed reaches
    /// [`from_seed`](Self::from_seed) at all - `a_generated_key_is_fresh_each_time`
    /// shows two calls differ - and that the signer wipes its own copy.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when the platform's randomness source fails.
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; SEED_LEN];
        random::fill(&mut seed)?;
        let signer = Self::from_seed(&seed);
        seed.zeroize();
        signer
    }

    /// The seed this signer was built from, in a zeroizing wrapper.
    ///
    /// A plain array would be a by-value copy of FIPS 204's `xi` that outlives
    /// this object's `Drop` and stays readable on the caller's stack; the
    /// wrapper clears it when the caller is done with it.
    #[must_use]
    pub fn to_seed(&self) -> zeroize::Zeroizing<[u8; SEED_LEN]> {
        zeroize::Zeroizing::new(self.seed)
    }

    /// Sign `msg` with the deterministic variant (FIPS 204 `rnd` = 0).
    ///
    /// Note the `expanded_key()` hop: `ml-dsa` puts both `Sign` variants on the
    /// expanded key, while the seed-shaped `SigningKey` only implements the
    /// `signature` crate's `Signer` trait (which is the deterministic form with
    /// an empty context). Reaching the variant explicitly is what lets both
    /// forms share one key object here.
    ///
    /// The same key and message always give the same [`SIGNATURE_LEN`] bytes.
    /// Prefer [`Signer::sign`] unless the signatures have to be reproducible
    /// (fixtures, on-disk vectors): hedging is the safer default.
    ///
    /// # Errors
    ///
    /// [`Error::Signing`] when the primitive fails - the rejection-sampling
    /// loop, or (for the hedged form) the randomness draw; `ml-dsa` reports
    /// both as one error.
    pub fn sign_deterministic(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let sig: ml_dsa::Signature<MlDsa65> = self
            .signing
            .expanded_key()
            .sign_deterministic(msg, &[])
            .map_err(|_| Error::Signing)?;
        Ok(sig.encode().as_slice().to_vec())
    }

    /// The [`PUBLIC_KEY_LEN`]-byte encoded public key, as
    /// [`MlDsa65Verifier::from_public_key`] wants it.
    #[must_use]
    pub fn encoded_public_key(&self) -> Vec<u8> {
        <Self as Signer>::public_key(self)
    }
}

impl std::fmt::Debug for MlDsa65Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the seed: `{:?}` ends up in logs. `debug_renders_as_the_type_name_only`
        // is what holds this line to that.
        f.debug_struct("MlDsa65Signer").finish_non_exhaustive()
    }
}

impl MlDsa65Signer {
    /// Zero the seed in place. `Drop` calls this; a test calls it directly so
    /// the wipe can be read back while the struct is still alive.
    fn wipe(&mut self) {
        self.seed.zeroize();
    }
}

/// Clears the seed; the expanded key is `ml-dsa`'s to clear, which it does
/// only with its `zeroize` feature on (declared in `Cargo.toml`).
///
/// Both are pinned, each the way it can be. The seed is this type's own field,
/// so a test in this module calls the wipe and reads it back. The expanded key
/// is `ml-dsa`'s, so a test binds it to `ZeroizeOnDrop` - a trait `ml-dsa`
/// implements only under that feature, so the bound pins the FEATURE rather
/// than the wipe itself. Reading the expanded key's bytes would take
/// `unsafe`, which this crate forbids - the bound is what stands in for it.
///
/// This `Drop` also asserts the wipe's result in place, and stops asserting
/// while another panic is unwinding. That assertion is a `debug_assert!`: a
/// release build compiles it out, because there is no test running to see it
/// fail.
impl Drop for MlDsa65Signer {
    fn drop(&mut self) {
        self.wipe();
        // Counted AFTER the wipe: a counter bumped first would say "Drop ran",
        // which `dead_code` already guarantees, and say nothing about whether
        // the wipe was reached.
        #[cfg(test)]
        WIPE_CALLS.with(|c| c.set(c.get() + 1));
        // Nothing can read this field after the drop, so the invariant that
        // the wipe held is checked HERE - the only place still running. It
        // catches a wipe whose effect is thrown away (a write-back, a
        // partial clear) that no test could see from outside. Compiled out in
        // release (`debug_assert!`), where the check would cost and no test
        // is running anyway.
        // Guarded on `panicking` because this runs inside a destructor: a
        // second panic while one is already unwinding aborts the process
        // instead of failing a test, which would take the whole binary's
        // remaining tests with it and hide the failure being reported.
        debug_assert!(
            std::thread::panicking() || self.seed.iter().all(|b| *b == 0),
            "Drop left the seed intact: {:02x?}",
            self.seed
        );
    }
}

// Counts `Drop`'s route through the wipe, so a test can see that the `Drop`
// impl actually takes it. A `Drop` that called nothing else would leave the
// seed readable, and the wipe tests drive `wipe` directly - they would not
// notice.
//
// Thread-local on purpose: the tests run in parallel, and a process-wide
// counter would be incremented by every other test's drops between a test's
// two reads.
#[cfg(test)]
thread_local! {
    static WIPE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Signer for MlDsa65Signer {
    fn alg(&self) -> AlgId {
        SIG_ML_DSA_65
    }

    /// Sign `msg` with the hedged variant: a fresh 32-byte `rnd` per signature.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        // `SysRng` is the OS CSPRNG; `ml-dsa` copies the 32 bytes it draws into
        // `rnd` itself, so this crate never holds the nonce in a buffer of its
        // own to wipe.
        let sig = self
            .signing
            .expanded_key()
            .sign_randomized(msg, &[], &mut getrandom::SysRng)
            .map_err(|_| Error::Signing)?;
        Ok(sig.encode().as_slice().to_vec())
    }

    fn public_key(&self) -> Vec<u8> {
        self.signing
            .expanded_key()
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec()
    }

    fn sig_len(&self) -> Option<usize> {
        Some(SIGNATURE_LEN)
    }

    fn sig_encoding(&self) -> SigEncoding {
        SigEncoding::Raw
    }
}

/// ML-DSA-65 verification key — verify only.
///
/// Holds an encoded public key. Build one with
/// [`from_public_key`](Self::from_public_key).
#[derive(Clone)]
pub struct MlDsa65Verifier {
    verifying: ml_dsa::VerifyingKey<MlDsa65>,
}

impl MlDsa65Verifier {
    /// Build a verifier from the [`PUBLIC_KEY_LEN`]-byte encoded public key.
    ///
    /// `ml-dsa`'s `pkDecode` is total — any 1952 bytes decode — so there is no
    /// malformed-key arm here: a wrong key surfaces as a failed verification,
    /// not as an error at construction. Length is still checked, because a
    /// 1951-byte slice is a caller bug rather than a bad guess at a key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] when `public_key` is not [`PUBLIC_KEY_LEN`]
    /// bytes.
    pub fn from_public_key(public_key: &[u8]) -> Result<Self> {
        let arr: ml_dsa::EncodedVerifyingKey<MlDsa65> = public_key
            .try_into()
            .map_err(|_| Error::length("ML-DSA-65 public key", PUBLIC_KEY_LEN, public_key.len()))?;
        Ok(Self {
            verifying: ml_dsa::VerifyingKey::decode(&arr),
        })
    }
}

impl std::fmt::Debug for MlDsa65Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa65Verifier").finish_non_exhaustive()
    }
}

impl Verifier for MlDsa65Verifier {
    fn alg(&self) -> AlgId {
        SIG_ML_DSA_65
    }

    /// Verify `sig` over `msg`.
    ///
    /// A signature that is not exactly [`SIGNATURE_LEN`] bytes is
    /// [`Error::InvalidLength`]; one of the right length that fails FIPS 204
    /// `sigDecode` or the verification equation is [`Error::InvalidSignature`].
    fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        use ml_dsa::Verifier as _;

        let sig = ml_dsa::Signature::<MlDsa65>::try_from(sig).map_err(|_| {
            if sig.len() == SIGNATURE_LEN {
                Error::InvalidSignature
            } else {
                Error::length("ML-DSA-65 signature", SIGNATURE_LEN, sig.len())
            }
        })?;
        self.verifying
            .verify(msg, &sig)
            .map_err(|_| Error::InvalidSignature)
    }

    fn sig_len(&self) -> Option<usize> {
        Some(SIGNATURE_LEN)
    }

    fn sig_encoding(&self) -> SigEncoding {
        SigEncoding::Raw
    }
}

/// The keyed constructors for [`SIG_ML_DSA_65`], reachable through [`signer`]
/// and [`verifier`].
///
/// A zero-sized type: there is no key in it, which is the whole point. It
/// exists so those two functions can return something `'static` without an
/// ambient key.
#[derive(Clone, Copy, Debug, Default)]
pub struct MlDsa65Factory;

impl MlDsa65Factory {
    /// Build a signer from a 32-byte seed; see [`MlDsa65Signer::from_seed`].
    ///
    /// # Errors
    ///
    /// As [`MlDsa65Signer::from_seed`].
    pub fn signer_from_seed(&self, seed: &[u8]) -> Result<MlDsa65Signer> {
        MlDsa65Signer::from_seed(seed)
    }

    /// Build a verifier from a 1952-byte public key; see
    /// [`MlDsa65Verifier::from_public_key`].
    ///
    /// # Errors
    ///
    /// As [`MlDsa65Verifier::from_public_key`].
    pub fn verifier_from_public_key(&self, public_key: &[u8]) -> Result<MlDsa65Verifier> {
        MlDsa65Verifier::from_public_key(public_key)
    }
}

/// The one factory instance.
pub static ML_DSA_65: MlDsa65Factory = MlDsa65Factory;

/// Keyless stand-in the registry hands back for [`SIG_ML_DSA_65`].
///
/// `StaticRegistry.signer` / `.verifier` return keyless implementations —
/// `classic::Ed25519Signer` is the other one — because they hand out shared
/// borrows and a signature needs a key that a shared static cannot hold. This
/// object answers the descriptive half of the traits ([`Signer::alg`],
/// [`Signer::sig_len`], [`Signer::sig_encoding`]) and returns
/// [`Error::Unsupported`] from the two calls that would need a key, pointing at
/// the keyed types. A caller that has the key uses [`MlDsa65Signer`] /
/// [`MlDsa65Verifier`] (or [`signer`] / [`verifier`]) directly.
#[derive(Clone, Copy, Debug, Default)]
pub struct MlDsa65Keyless;

impl Signer for MlDsa65Keyless {
    fn alg(&self) -> AlgId {
        SIG_ML_DSA_65
    }

    fn sign(&self, _msg: &[u8]) -> Result<Vec<u8>> {
        Err(Error::Unsupported(
            "ML-DSA-65 signing requires a key; use pq::MlDsa65Signer::from_seed",
        ))
    }

    fn public_key(&self) -> Vec<u8> {
        Vec::new()
    }

    fn sig_len(&self) -> Option<usize> {
        Some(SIGNATURE_LEN)
    }

    fn sig_encoding(&self) -> SigEncoding {
        SigEncoding::Raw
    }
}

impl Verifier for MlDsa65Keyless {
    fn alg(&self) -> AlgId {
        SIG_ML_DSA_65
    }

    fn verify(&self, _msg: &[u8], _sig: &[u8]) -> Result<()> {
        Err(Error::Unsupported(
            "ML-DSA-65 verification requires a public key; use pq::MlDsa65Verifier::from_public_key",
        ))
    }

    fn sig_len(&self) -> Option<usize> {
        Some(SIGNATURE_LEN)
    }

    fn sig_encoding(&self) -> SigEncoding {
        SigEncoding::Raw
    }
}

/// The keyless instance the registry returns for [`SIG_ML_DSA_65`].
pub static ML_DSA_65_SIGNER: MlDsa65Keyless = MlDsa65Keyless;
/// The keyless instance the registry returns for [`SIG_ML_DSA_65`].
pub static ML_DSA_65_VERIFIER: MlDsa65Keyless = MlDsa65Keyless;

/// The signing constructor for `id`, or `None` when this build has no
/// implementation for it.
///
/// The registry-shaped door for signing: a caller that holds an [`AlgId`] from
/// configuration can reach ML-DSA-65 by name, the same way it reaches every
/// other algorithm through [`Registry::signer`](crate::Registry::signer) — the
/// difference is that this one returns a *factory* rather than a borrowed
/// object, because a signature needs a key that a shared static cannot carry.
#[must_use]
pub fn signer(id: AlgId) -> Option<&'static MlDsa65Factory> {
    (id == SIG_ML_DSA_65).then_some(&ML_DSA_65)
}

/// The verification constructor for `id`, or `None` when this build has no
/// implementation for it.
///
/// Same shape as [`signer`]: only [`SIG_ML_DSA_65`] resolves, because this
/// crate has no verify-only post-quantum algorithm to distinguish it from.
#[must_use]
pub fn verifier(id: AlgId) -> Option<&'static MlDsa65Factory> {
    (id == SIG_ML_DSA_65).then_some(&ML_DSA_65)
}

// # ML-KEM: still identifiers only
//
// `KEM_ML_KEM_768` and `KEM_ML_KEM_1024` keep answering `None` everywhere.
// `ml-kem` cannot be declared in this workspace: `packages/config/Cargo.toml`
// records that age pins one major of it and the family's consumers another, and
// two majors of the same crate in one graph is not a facade decision. When that
// conflict is resolved the implementation goes here and `Kem` gains its
// registry arm; until then the identifier names an algorithm this crate cannot
// provide, which is exactly what [`crate::registry::pq_slots::is_implemented`]
// reports.

#[cfg(test)]
mod zeroize_tests {
    use super::*;
    use zeroize::ZeroizeOnDrop;

    /// The seed wipe zeroes the seed - read back through the field while the
    /// struct is still alive, so no pointer arithmetic is involved.
    ///
    /// This drives `wipe` directly, not `Drop`; the hop from `Drop` into it is
    /// pinned by `drop_routes_through_the_wipe` and, for the wipe's RESULT, by
    /// the assertion inside `Drop` itself. What this test covers is the wipe.
    ///
    /// MUT:wipe-forgets-the-seed - make `wipe` a no-op and this reads the
    /// original bytes back.
    #[test]
    fn the_seed_wipe_zeroes_it() {
        let mut signer = MlDsa65Signer::from_seed(&[0xAB; SEED_LEN]).unwrap();
        assert_eq!(
            signer.seed, [0xAB; SEED_LEN],
            "the seed is where we think it is"
        );
        signer.wipe();
        assert!(
            signer.seed.iter().all(|b| *b == 0),
            "the seed must be zeroed by the wipe, read back as {:02x?}",
            signer.seed
        );
    }

    /// `{:?}` on a signer is exactly the type name and nothing else.
    ///
    /// A `Debug` that prints the seed puts FIPS 204's `xi` into every log line
    /// that formats the signer. Searching the output for the seed is a
    /// blacklist, and a formatter can always pick an encoding the probes do
    /// not list - octal, binary, a u16 pair - so the assertion is a whitelist
    /// instead: the whole render must equal the one string the impl is allowed
    /// to produce. Any added field, in any encoding, changes the render.
    ///
    /// MUT:debug-prints-the-seed - add any field to the `Debug` impl and the
    /// render no longer matches.
    #[test]
    fn debug_renders_as_the_type_name_only() {
        let signer = MlDsa65Signer::from_seed(&[0xA5; SEED_LEN]).unwrap();
        assert_eq!(format!("{signer:?}"), "MlDsa65Signer { .. }");
        // And the alternate form, which an impl can branch on separately:
        // `f.alternate()` lets a `Debug` print one thing for `{:?}` and
        // another (multi-line) for `{:#?}`. Both must be the type alone.
        assert_eq!(format!("{signer:#?}"), "MlDsa65Signer { .. }");
    }

    /// `Drop` reaches the wipe.
    ///
    /// The other wipe test calls `wipe` directly, so a `Drop` that stopped
    /// calling it would leave the seed intact and every test green. This one
    /// drops a signer and reads the counter.
    ///
    /// MUT:drop-skips-the-wipe - empty the `Drop` body's call and this stays
    /// at zero.
    #[test]
    fn drop_routes_through_the_wipe() {
        let before = super::WIPE_CALLS.with(std::cell::Cell::get);
        drop(MlDsa65Signer::from_seed(&[0x11; SEED_LEN]).unwrap());
        let after = super::WIPE_CALLS.with(std::cell::Cell::get);
        assert_eq!(after, before + 1, "dropping a signer must run the wipe");
    }

    /// `ml-dsa`'s expanded key clears itself on drop, which it does only with
    /// its `zeroize` feature on. The bound is the compile-time form of that
    /// check: drop the feature and the `impl` is gone, and so is this test's
    /// right to compile.
    ///
    /// MUT:ml-dsa-without-zeroize - remove the `zeroize` feature from the
    /// `ml-dsa` dependency and this fails to compile.
    #[test]
    fn the_expanded_key_zeroes_itself_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>(_t: &T) {}
        let signer = MlDsa65Signer::from_seed(&[0xCD; SEED_LEN]).unwrap();
        assert_zeroize_on_drop(&signer.signing);
    }
}
