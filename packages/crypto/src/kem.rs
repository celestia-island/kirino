//! Key encapsulation: **ML-KEM-768** (FIPS 203).
//!
//! This is the facade's first [`Kem`] implementation, and the first place in
//! this workspace where ML-KEM is reachable at all. `kem/ml-kem-1024` is still
//! declared and unimplemented — see [`ciphertext_len`](Kem::ciphertext_len) and
//! the note at the end of this file.
//!
//! # Bytes on the wire, not `ml_kem` types
//!
//! Nothing in this module's public surface names an `ml_kem` type. A
//! decapsulation key is the **64-byte seed `d ‖ z`** — the input FIPS 203
//! `ML-KEM.KeyGen_internal` takes — an encapsulation key is the 1184-byte `ek`,
//! and a ciphertext is the 1088-byte `c`. That is the same choice `pq` makes for
//! ML-DSA-65, and it has the same payoff: this crate is where the choice of
//! post-quantum crate can change without touching a caller.
//!
//! # Why the seed and not the expanded key
//!
//! FIPS 203 defines two decapsulation-key encodings: the 64-byte seed and the
//! 2400-byte expanded form (`dkPKE ‖ ek ‖ H(ek) ‖ z`). This module stores the
//! seed, for three reasons:
//!
//! * **It is what the standard's key generation consumes.** [`MlKem768::from_seed`]
//!   is FIPS 203 `KeyGen`, start to finish; the expanded form is its output
//!   written a different way.
//! * **The expanded form cannot be folded back.** `dkPKE` holds `s` and `e`,
//!   the expanded form holds no `d`, so a caller handed 2400 bytes cannot get
//!   the seed back — and two encodings for one key would mean two things to
//!   store, compare and rotate.
//! * **`ml-kem` deprecated the alternative.** `DecapsulationKey::from_expanded`
//!   has carried `#[deprecated]` since 0.3.0 ("use `from_seed` instead"), so
//!   the facade does not build on it.
//!
//! The consequence is visible in the KAT fixtures: the ACVP *decapsulation*
//! vectors ship the expanded key, so they cannot be driven from a seed. The
//! tests drive them through the deprecated constructor instead — the one place
//! in this crate that touches it — and pin the answers; the facade's own pins
//! are the pair a seed can produce — key generation `(d, z) → ek` and
//! encapsulation `(ek, m) → (c, K)` — plus the round trip through this crate's
//! own decapsulation.
//!
//! # Decapsulation does not fail
//!
//! FIPS 203 `Decaps` is **implicitly rejecting**: a ciphertext that does not
//! decapsulate correctly yields a second, unrelated shared secret derived from
//! `z` (`K̄ = J(z ‖ c)`), not an error. [`Kem::decapsulate`] therefore reports a
//! length error for a ciphertext that is not [`CIPHERTEXT_LEN`] bytes and
//! *nothing else* — a well-formed ciphertext from a different key comes back as
//! a 32-byte secret that simply differs. Turning that into `Err` here would be
//! the facade inventing a behaviour the standard does not have, and it would
//! hand a caller a distinguishing oracle the standard went out of its way to
//! remove. The caller's job is to authenticate the shared secret at the AEAD
//! layer, which is where FIPS 203 puts the check.
//!
//! # Where the randomness comes from
//!
//! `ml-kem`'s own `encapsulate()` exists only under that crate's `getrandom`
//! feature. This crate does not turn it on: the facade draws the 32-byte
//! encapsulation message `m` from its own `crate::Rng` and calls
//! `encapsulate_deterministic`, so the crate's randomness policy stays in one
//! place (`crate::classic` and `crate::pq` do the same, through
//! `crate::random`) and [`MlKem768::encapsulate_deterministic`] can reproduce a
//! ciphertext for a fixture.
//!
//! ```
//! # #[cfg(feature = "kem")] {
//! use kirino_crypto::{kem::MlKem768, registry::pq_slots, Kem, KEM_ML_KEM_768};
//!
//! assert!(pq_slots::is_implemented(KEM_ML_KEM_768));
//! let key = MlKem768.generate().expect("the OS source answers");
//! let (ciphertext, secret) = MlKem768.encapsulate(&key.public_key()).unwrap();
//! assert_eq!(ciphertext.len(), 1088);
//! assert_eq!(
//!     MlKem768.decapsulate(&key.to_seed()[..], &ciphertext).unwrap(),
//!     secret
//! );
//! # }
//! ```

use ml_kem::{
    kem::{Decapsulate as _, KeyExport as _},
    FromSeed as _, MlKem768 as MlKem768Core,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    alg::{AlgId, Error, Kem, Result, KEM_ML_KEM_768},
    random,
};

/// Length of a decapsulation seed: `d ‖ z` in FIPS 203 `KeyGen_internal`.
pub const SEED_LEN: usize = 64;
/// Length of an ML-KEM-768 encapsulation key (`ek`, FIPS 203 Table 3).
pub const PUBLIC_KEY_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext (`c`, FIPS 203 Table 3).
pub const CIPHERTEXT_LEN: usize = 1088;
/// Length of an ML-KEM-768 shared secret (`K`, FIPS 203 Table 3).
pub const SHARED_SECRET_LEN: usize = 32;
/// Length of the encapsulation message a sender draws (`m`, FIPS 203 Algorithms
/// 19 and 20). Not part of any key: it is the 32 random bytes that make an
/// encapsulation fresh.
pub const ENCAPSULATION_MESSAGE_LEN: usize = 32;

/// The key pair FIPS 203 `KeyGen` produces, in this crate's byte form.
///
/// Built by [`MlKem768::generate`] or [`MlKem768::from_seed`]; the secret half
/// is [`to_seed`](Self::to_seed), never a field a caller can read.
pub struct MlKem768KeyPair {
    /// The 64-byte seed. Cleared on drop, and read back only through
    /// [`to_seed`](Self::to_seed), which hands out a zeroizing copy.
    seed: [u8; SEED_LEN],
    /// The 1184-byte `ek`. Public, so no wiping is owed.
    public_key: [u8; PUBLIC_KEY_LEN],
}

impl MlKem768KeyPair {
    /// The encapsulation key, as [`Kem::encapsulate`] takes it.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.to_vec()
    }

    /// The decapsulation seed, in a zeroizing wrapper.
    ///
    /// A plain array would be a by-value copy of FIPS 203's `d ‖ z` that
    /// outlives this object's `Drop` and stays readable on the caller's stack;
    /// the wrapper clears it when the caller is done with it. The wrapper is
    /// the one `crate::pq::MlDsa65Signer::to_seed` returns, re-exported at
    /// the crate root whenever `kem` or `pq` is on.
    #[must_use]
    pub fn to_seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        Zeroizing::new(self.seed)
    }
}

impl std::fmt::Debug for MlKem768KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the seed: `{:?}` ends up in logs.
        f.debug_struct("MlKem768KeyPair").finish_non_exhaustive()
    }
}

impl MlKem768KeyPair {
    /// Zero the seed in place. `Drop` calls this; a test calls it directly so
    /// the wipe can be read back while the struct is still alive.
    fn wipe(&mut self) {
        self.seed.zeroize();
    }
}

/// Clears the seed. `ml-kem`'s `DecapsulationKey` clears its own expanded state
/// only with that crate's `zeroize` feature, which `Cargo.toml` turns on; the
/// bound in this module's tests is what pins the feature.
///
/// Same shape as `pq::MlDsa65Signer`'s `Drop`: the wipe is counted so a test
/// can see that `Drop` reaches it, and the result is asserted in place with a
/// `debug_assert!` (compiled out in release, where no test is watching) guarded
/// on `panicking` so a second panic inside a destructor cannot abort the
/// process and take the rest of the binary's tests with it.
impl Drop for MlKem768KeyPair {
    fn drop(&mut self) {
        self.wipe();
        #[cfg(test)]
        WIPE_CALLS.with(|c| c.set(c.get() + 1));
        debug_assert!(
            std::thread::panicking() || self.seed.iter().all(|b| *b == 0),
            "Drop left the seed intact: {:02x?}",
            self.seed
        );
    }
}

// Counts `Drop`'s route through the wipe. Thread-local for the same reason
// `pq`'s counter is: the tests run in parallel, and a process-wide counter
// would be bumped by other tests' drops between a test's two reads.
#[cfg(test)]
thread_local! {
    static WIPE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// ML-KEM-768 (FIPS 203, security category 3): encapsulate and decapsulate.
///
/// A zero-sized type. Unlike ML-DSA-65 there is **no ambient key problem** to
/// hand back from the registry: both operations take their key as an argument
/// ([`Kem::encapsulate`] takes the peer's `ek`, [`Kem::decapsulate`] takes the
/// local seed), so the registry can return this type itself rather than a
/// keyless stand-in. That is why `StaticRegistry.kem(KEM_ML_KEM_768)` answers
/// with a working implementation and `StaticRegistry.signer(SIG_ML_DSA_65)`
/// answers with one that refuses.
///
/// ```
/// # #[cfg(feature = "kem")] {
/// use kirino_crypto::{kem::MlKem768, Kem};
///
/// let seed = [0x5Au8; 64];
/// let key = MlKem768.from_seed(&seed).unwrap();
/// let (ciphertext, secret) = MlKem768.encapsulate(&key.public_key()).unwrap();
/// // A different key's seed decapsulates the same ciphertext to a DIFFERENT
/// // secret rather than failing: FIPS 203 decapsulation is implicitly rejecting.
/// let other = MlKem768.from_seed(&[0x5Bu8; 64]).unwrap();
/// let wrong = MlKem768.decapsulate(&other.to_seed()[..], &ciphertext).unwrap();
/// assert_eq!(wrong.len(), 32);
/// assert_ne!(wrong, secret);
/// # }
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct MlKem768;

impl MlKem768 {
    /// FIPS 203 `KeyGen` from the 64-byte seed `d ‖ z`.
    ///
    /// The same seed always gives the same key pair, which is what makes a
    /// stored configuration reproducible and the ACVP key-generation vectors
    /// checkable.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] when `seed` is not [`SEED_LEN`] bytes. There is
    /// no other failure: every 64-byte string is a valid seed.
    pub fn from_seed(&self, seed: &[u8]) -> Result<MlKem768KeyPair> {
        let seed: [u8; SEED_LEN] = seed
            .try_into()
            .map_err(|_| Error::length("ML-KEM-768 seed", SEED_LEN, seed.len()))?;
        let (_, encapsulation) = MlKem768Core::from_seed(&seed.into());
        Ok(MlKem768KeyPair {
            seed,
            public_key: encapsulation.to_bytes().into(),
        })
    }

    /// Generate a fresh key pair from the OS CSPRNG.
    ///
    /// The scratch seed is zeroed on the way out, the same way
    /// `pq::MlDsa65Signer::generate` does it — and with the same caveat: that
    /// wipe is not pinned, because it clears a local that no longer exists when
    /// the function returns.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when the platform's randomness source fails.
    pub fn generate(&self) -> Result<MlKem768KeyPair> {
        let mut seed = [0u8; SEED_LEN];
        random::fill(&mut seed)?;
        let key = self.from_seed(&seed);
        seed.zeroize();
        key
    }

    /// Encapsulate with an explicit 32-byte encapsulation message `m`.
    ///
    /// This is FIPS 203 `Encaps` with `m` supplied: the caller hands over the
    /// random bytes and gets exactly the `(c, K)` the algorithm defines. It
    /// exists for reproducible vectors — `(ek, m) → (c, K)` is what the ACVP
    /// encapsulation fixtures contain — and it is the step
    /// [`Kem::encapsulate`] performs after drawing `m`, not a second
    /// construction.
    ///
    /// **Do not pass a low-entropy `m`.** `K`'s secrecy rests on `m` being
    /// unpredictable to anyone but the sender; [`Kem::encapsulate`] draws it
    /// from the OS source, and that is what production callers want. This door
    /// is for a caller that already has its own randomness or its own vector.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] when `public_key` is not [`PUBLIC_KEY_LEN`]
    /// bytes or `message` is not [`ENCAPSULATION_MESSAGE_LEN`] bytes;
    /// [`Error::Malformed`] when `public_key` is that long but `ml-kem`'s
    /// `EncapsulationKey::new` rejects it. That check is FIPS 203's modulus
    /// check on the encoded key, so a rejection means the bytes are not a
    /// canonical `ek` — not that the key is merely someone else's.
    pub fn encapsulate_deterministic(
        &self,
        public_key: &[u8],
        message: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let encapsulation = self.encapsulation_key(public_key)?;
        let message: [u8; ENCAPSULATION_MESSAGE_LEN] = message.try_into().map_err(|_| {
            Error::length(
                "ML-KEM-768 encapsulation message",
                ENCAPSULATION_MESSAGE_LEN,
                message.len(),
            )
        })?;
        let (ciphertext, secret) = encapsulation.encapsulate_deterministic(&message.into());
        Ok((ciphertext.as_slice().to_vec(), secret.as_slice().to_vec()))
    }

    /// Rebuild the typed encapsulation key from `ek`, with the length and
    /// modulus checks `Kem::encapsulate` documents.
    fn encapsulation_key(
        &self,
        public_key: &[u8],
    ) -> Result<ml_kem::EncapsulationKey<MlKem768Core>> {
        let encoded: [u8; PUBLIC_KEY_LEN] = public_key.try_into().map_err(|_| {
            Error::length(
                "ML-KEM-768 encapsulation key",
                PUBLIC_KEY_LEN,
                public_key.len(),
            )
        })?;
        ml_kem::EncapsulationKey::new(&encoded.into()).map_err(|_| {
            Error::Malformed(
                "ML-KEM-768 encapsulation key is not a canonical `ek` (FIPS 203 modulus check)",
            )
        })
    }

    /// Rebuild the typed decapsulation key from the 64-byte seed.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] when `seed` is not [`SEED_LEN`] bytes.
    fn decapsulation_key(&self, seed: &[u8]) -> Result<ml_kem::DecapsulationKey<MlKem768Core>> {
        let seed: [u8; SEED_LEN] = seed
            .try_into()
            .map_err(|_| Error::length("ML-KEM-768 seed", SEED_LEN, seed.len()))?;
        Ok(ml_kem::DecapsulationKey::from_seed(seed.into()))
    }
}

impl Kem for MlKem768 {
    fn alg(&self) -> AlgId {
        KEM_ML_KEM_768
    }

    /// Encapsulate a fresh shared secret to `public_key`; `(ciphertext, secret)`.
    ///
    /// The 32-byte encapsulation message `m` comes from the OS source through
    /// `crate::random`; two calls over one key therefore differ.
    ///
    /// # Errors
    ///
    /// As [`encapsulate_deterministic`](Self::encapsulate_deterministic), plus
    /// [`Error::Random`] when the platform's randomness source fails.
    fn encapsulate(&self, public_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let encapsulation = self.encapsulation_key(public_key)?;
        let mut message = [0u8; ENCAPSULATION_MESSAGE_LEN];
        random::fill(&mut message)?;
        let (ciphertext, secret) = encapsulation.encapsulate_deterministic(&message.into());
        message.zeroize();
        Ok((ciphertext.as_slice().to_vec(), secret.as_slice().to_vec()))
    }

    /// Recover the shared secret from a ciphertext.
    ///
    /// `secret_key` is the 64-byte seed — the same bytes
    /// [`MlKem768KeyPair::to_seed`] returns, not the 2400-byte expanded key.
    ///
    /// **This does not authenticate.** FIPS 203 `Decaps` is implicitly
    /// rejecting: a ciphertext from another key, or a tampered one, returns a
    /// different 32-byte secret instead of an error (see the module note). The
    /// only `Err` this can return is a length mismatch on `secret_key` or
    /// `ciphertext`; a caller that needs to know the secret is the peer's must
    /// confirm it at the AEAD layer.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] when `secret_key` is not [`SEED_LEN`] bytes or
    /// `ciphertext` is not [`CIPHERTEXT_LEN`] bytes.
    fn decapsulate(&self, secret_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let decapsulation = self.decapsulation_key(secret_key)?;
        let ciphertext: [u8; CIPHERTEXT_LEN] = ciphertext.try_into().map_err(|_| {
            Error::length("ML-KEM-768 ciphertext", CIPHERTEXT_LEN, ciphertext.len())
        })?;
        let secret = decapsulation.decapsulate(&ciphertext.into());
        Ok(secret.as_slice().to_vec())
    }

    fn ciphertext_len(&self) -> usize {
        CIPHERTEXT_LEN
    }

    fn shared_secret_len(&self) -> usize {
        SHARED_SECRET_LEN
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    /// The seed wipe zeroes the seed — read back through the field while the
    /// struct is still alive, so no pointer arithmetic is involved.
    ///
    /// This drives `wipe` directly, not `Drop`; the hop from `Drop` into it is
    /// pinned by `drop_routes_through_the_wipe`. That split is why both exist: a
    /// `Drop` that stopped calling the wipe would leave the seed readable and
    /// this test green.
    ///
    /// MUT:wipe-forgets-the-seed — make `wipe` a no-op and this reads the
    /// original bytes back.
    #[test]
    fn the_seed_wipe_zeroes_it() {
        let mut key = MlKem768.from_seed(&[0xAB; SEED_LEN]).unwrap();
        assert_eq!(
            key.seed, [0xAB; SEED_LEN],
            "the seed is where we think it is"
        );
        key.wipe();
        assert!(
            key.seed.iter().all(|b| *b == 0),
            "the seed must be zeroed by the wipe, read back as {:02x?}",
            key.seed
        );
    }

    /// `Drop` reaches the wipe.
    ///
    /// MUT:drop-skips-the-wipe — empty the `Drop` body's call and the counter
    /// stays put.
    #[test]
    fn drop_routes_through_the_wipe() {
        let before = WIPE_CALLS.with(std::cell::Cell::get);
        drop(MlKem768.from_seed(&[0x11; SEED_LEN]).unwrap());
        let after = WIPE_CALLS.with(std::cell::Cell::get);
        assert_eq!(after, before + 1, "dropping a key pair must run the wipe");
    }
}

// # ML-KEM-1024: still an identifier only
//
// `KEM_ML_KEM_1024` names an algorithm this build cannot perform, in every
// feature combination. `ml-kem 0.3` does ship `MlKem1024`, so the reason is no
// longer "the crate cannot enter the graph" — it is scope: 1024 doubles the
// key (1568-byte `ek`), the ciphertext (1568 bytes) and the pinned-vector
// budget for a parameter set no consumer has asked for. Adding it is a second
// arm here plus a KAT group; until then
// `crate::registry::pq_slots::is_implemented` answers `false` for it, which is
// what a capability report should say.
