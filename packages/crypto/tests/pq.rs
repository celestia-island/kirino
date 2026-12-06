//! ML-DSA-65 through the facade, checked against FIPS 204 and against the
//! second implementation already in this workspace (`kirino-session`'s).
//!
//! Three claims, one section each:
//!
//! 1. the facade round-trips and rejects — sign, verify, and the ways a
//!    verifier must say no (wrong message, wrong key, truncated signature);
//! 2. the bytes are FIPS 204's, not merely self-consistent — the seed from the
//!    `ml-dsa` crate's example corpus must produce the public key recorded next
//!    to it in `lamps-wg/dilithium-certificates`;
//! 3. the two crates agree — a signature made here verifies there, and one
//!    made there verifies here.

#![cfg(feature = "pq")]

use kirino_crypto::{
    pq::{self, MlDsa65Signer, MlDsa65Verifier, PUBLIC_KEY_LEN, SEED_LEN, SIGNATURE_LEN},
    registry::pq_slots,
    Error, Registry, SigEncoding, Signer, StaticRegistry, Verifier, KEM_ML_KEM_1024,
    KEM_ML_KEM_768, SIG_ED25519, SIG_ML_DSA_65,
};

/// The seed from `ml-dsa 0.1.2`'s example corpus
/// (`tests/examples/ML-DSA-65-seed.priv`): `00 01 02 … 1f`.
fn example_seed() -> [u8; SEED_LEN] {
    let mut seed = [0u8; SEED_LEN];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = i as u8;
    }
    seed
}

/// The first 32 bytes of `ML-DSA-65.pub` (the `rho` that opens `pkEncode`).
///
/// Only the prefix is pinned: 1952 bytes of hex would bury the review, and
/// `rho` is the part that `KeyGen` derives from the seed directly — if the
/// crates disagreed about the seed expansion this is the first thing to move.
const EXAMPLE_PUBLIC_KEY_PREFIX_HEX: &str =
    "48683d91978e31eb3dddb8b0473482d2b88a5f625949fd8f58a561e696bd4c27";

/// The keyed signer for one identifier, through the registry-shaped door.
fn new_signer(seed: &[u8]) -> MlDsa65Signer {
    pq::signer(SIG_ML_DSA_65)
        .expect("pq is compiled in")
        .signer_from_seed(seed)
        .expect("correct seed length")
}

/// A verifier for `signer`'s public key.
fn verifier_of(signer: &MlDsa65Signer) -> MlDsa65Verifier {
    pq::verifier(SIG_ML_DSA_65)
        .expect("pq is compiled in")
        .verifier_from_public_key(&signer.encoded_public_key())
        .expect("correct public-key length")
}

#[test]
fn sign_verify_round_trip() {
    let signer = new_signer(&[1u8; 32]);
    let verifier = verifier_of(&signer);
    let msg = b"the quick brown fox jumps over the lazy dog";

    let sig = signer.sign(msg).unwrap();
    assert_eq!(sig.len(), SIGNATURE_LEN);
    verifier.verify(msg, &sig).unwrap();

    // FIPS 204 hashes the message, so empty and large inputs work too.
    for msg in [&b""[..], &[0x42u8; 100_000][..]] {
        let sig = signer.sign(msg).unwrap();
        verifier.verify(msg, &sig).unwrap();
    }
}

#[test]
fn one_flipped_message_byte_is_rejected() {
    let signer = new_signer(&[2u8; 32]);
    let verifier = verifier_of(&signer);
    let msg = b"signed payload";
    let sig = signer.sign(msg).unwrap();
    verifier.verify(msg, &sig).unwrap();

    let mut tampered = msg.to_vec();
    tampered[0] ^= 0x01;
    assert!(matches!(
        verifier.verify(&tampered, &sig),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn one_flipped_signature_byte_is_rejected() {
    let signer = new_signer(&[3u8; 32]);
    let verifier = verifier_of(&signer);
    let msg = b"signed payload";

    let mut sig = signer.sign_deterministic(msg).unwrap();
    verifier.verify(msg, &sig).unwrap();

    // The hint section is the tail of `sigEncode`: flipping a byte there keeps
    // the length right, so this is `sigDecode` plus the verification equation
    // rejecting rather than a length check.
    let last = sig.len() - 1;
    sig[last] ^= 0x01;
    assert!(matches!(
        verifier.verify(msg, &sig),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn a_different_public_key_is_rejected() {
    let signer = new_signer(&[4u8; 32]);
    let verifier = verifier_of(&new_signer(&[5u8; 32]));
    let msg = b"signed payload";

    let sig = signer.sign(msg).unwrap();
    assert!(matches!(
        verifier.verify(msg, &sig),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn a_truncated_signature_is_a_length_error_not_a_hit() {
    let signer = new_signer(&[6u8; 32]);
    let verifier = verifier_of(&signer);
    let msg = b"signed payload";
    let sig = signer.sign(msg).unwrap();

    for cut in [0, 1, SIGNATURE_LEN - 1] {
        match verifier.verify(msg, &sig[..cut]) {
            Err(Error::InvalidLength {
                what,
                expected,
                actual,
            }) => {
                assert_eq!(what, "ML-DSA-65 signature");
                assert_eq!(expected, SIGNATURE_LEN);
                assert_eq!(actual, cut);
            }
            other => panic!("truncation to {cut} bytes gave {other:?}"),
        }
    }

    // One byte too long is also a length error, not an accepted prefix.
    let mut long = sig;
    long.push(0);
    assert!(matches!(
        verifier.verify(msg, &long),
        Err(Error::InvalidLength { actual, .. }) if actual == SIGNATURE_LEN + 1
    ));
}

#[test]
fn reported_sizes_are_fips_204_sizes() {
    let signer = new_signer(&[7u8; 32]);
    assert_eq!(Signer::sig_len(&signer), Some(SIGNATURE_LEN));
    assert_eq!(Signer::sig_encoding(&signer), SigEncoding::Raw);
    assert_eq!(Signer::alg(&signer), SIG_ML_DSA_65);
    assert_eq!(signer.public_key().len(), PUBLIC_KEY_LEN);
    assert_eq!(&*signer.to_seed(), &[7u8; 32]);

    let verifier = verifier_of(&signer);
    assert_eq!(Verifier::sig_len(&verifier), Some(SIGNATURE_LEN));
    assert_eq!(Verifier::sig_encoding(&verifier), SigEncoding::Raw);
    assert_eq!(Verifier::alg(&verifier), SIG_ML_DSA_65);
}

#[test]
fn the_pq_slot_follows_the_feature() {
    // `pq` is compiled in here, so the slot is filled...
    assert!(pq_slots::is_implemented(SIG_ML_DSA_65));
    assert!(StaticRegistry::implemented_ids().contains(&SIG_ML_DSA_65));
    // ...and each KEM slot follows its OWN feature, not this one: ML-KEM-768
    // tracks `kem` (see `tests/kem.rs`), and the 1024 slot is empty in every
    // build. `--all-features` turns `kem` on alongside `pq`, so this must be
    // `cfg!`, not `false`.
    assert_eq!(
        pq_slots::is_implemented(KEM_ML_KEM_768),
        cfg!(feature = "kem"),
        "kem/ml-kem-768 follows `kem`, never `pq`"
    );
    assert!(!pq_slots::is_implemented(KEM_ML_KEM_1024));
    // ...and the key-carrying accessors answer with a keyless stand-in: it
    // describes the algorithm and refuses the two calls that need a key.
    let registry_signer = StaticRegistry.signer(SIG_ML_DSA_65).unwrap();
    assert_eq!(registry_signer.alg(), SIG_ML_DSA_65);
    assert_eq!(registry_signer.sig_len(), Some(SIGNATURE_LEN));
    assert_eq!(registry_signer.sig_encoding(), SigEncoding::Raw);
    assert!(matches!(
        registry_signer.sign(b"no key here"),
        Err(Error::Unsupported(_))
    ));
    let registry_verifier = StaticRegistry.verifier(SIG_ML_DSA_65).unwrap();
    assert_eq!(registry_verifier.alg(), SIG_ML_DSA_65);
    assert!(matches!(
        registry_verifier.verify(b"no key here", &[0u8; SIGNATURE_LEN]),
        Err(Error::Unsupported(_))
    ));
    // The keyed doors are the ones a real caller uses.
    assert!(pq::signer(SIG_ML_DSA_65).is_some());
    assert!(pq::verifier(SIG_ML_DSA_65).is_some());
    // The doors are keyed by identifier: another algorithm gets nothing.
    assert!(pq::signer(SIG_ED25519).is_none());
    assert!(pq::verifier(SIG_ED25519).is_none());
}

#[test]
fn the_public_key_matches_the_corpus_vector() {
    // MUT:pq-seed-expansion-drift (deriving `rho` differently reds this).
    let public_key = new_signer(&example_seed()).encoded_public_key();
    assert_eq!(public_key.len(), PUBLIC_KEY_LEN);
    assert_eq!(
        hex::encode(&public_key[..32]),
        EXAMPLE_PUBLIC_KEY_PREFIX_HEX
    );
}

/// Sign here, verify with `kirino-session`'s ML-DSA-65 machinery.
#[test]
fn a_signature_from_this_crate_verifies_in_kirino_session() {
    use ml_dsa::{KeyExport as _, Keypair as _, Verifier as _};

    let session_key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&example_seed().into());
    let signer = new_signer(&example_seed());

    // If the two crates disagreed about `KeyGen`, the public keys would differ
    // and the signatures below would not verify.
    assert_eq!(
        signer.encoded_public_key(),
        session_key.verifying_key().to_bytes().as_slice(),
        "the two crates derive different public keys from the same seed"
    );

    let msg = b"header.payload";
    for sig in [
        signer.sign(msg).unwrap(),
        signer.sign_deterministic(msg).unwrap(),
    ] {
        let sig = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(&sig[..]).unwrap();
        session_key
            .verifying_key()
            .verify(msg, &sig)
            .expect("session must accept a signature made by kirino-crypto");
    }
}

/// Verify here a signature made by `kirino-session`'s ML-DSA-65 signer.
#[test]
fn a_signature_from_kirino_session_verifies_here() {
    use ml_dsa::{KeyExport as _, Keypair as _, SignatureEncoding, Signer as _};

    let session_key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&example_seed().into());
    let verifier =
        MlDsa65Verifier::from_public_key(session_key.verifying_key().to_bytes().as_slice())
            .unwrap();

    let msg = b"header.payload";
    let sig = session_key.sign(msg);
    verifier
        .verify(msg, sig.to_bytes().as_slice())
        .expect("kirino-crypto must accept a signature made by kirino-session");

    // And a signature over one message does not verify against another.
    // MUT:verify-ignores-the-message
    assert!(matches!(
        verifier.verify(b"other.payload", sig.to_bytes().as_slice()),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn deterministic_signing_is_reproducible() {
    let signer = new_signer(&[8u8; 32]);
    let msg = b"reproducible";

    let first = signer.sign_deterministic(msg).unwrap();
    let second = signer.sign_deterministic(msg).unwrap();
    assert_eq!(first, second, "deterministic signing must be byte-stable");
    assert_eq!(first.len(), SIGNATURE_LEN);
}

#[test]
fn hedged_signing_does_not_repeat_and_still_verifies() {
    // FIPS 204's hedged variant draws a fresh `rnd`, so two signatures over the
    // same message differ yet both verify. A repeat here means the RNG is wired
    // to a constant.
    let signer = new_signer(&[9u8; 32]);
    let verifier = verifier_of(&signer);
    let msg = b"hedged";

    let a = signer.sign(msg).unwrap();
    let b = signer.sign(msg).unwrap();
    assert_ne!(a, b, "hedged signing must draw fresh randomness");
    verifier.verify(msg, &a).unwrap();
    verifier.verify(msg, &b).unwrap();

    // The deterministic variant differs from the hedged ones and also verifies:
    // the two differ only in `rnd`.
    let d = signer.sign_deterministic(msg).unwrap();
    assert_ne!(a, d);
    verifier.verify(msg, &d).unwrap();
}

#[test]
fn malformed_inputs_are_rejected_at_construction() {
    for bad in [&[0u8; SEED_LEN - 1][..], &[0u8; SEED_LEN + 1][..], &[][..]] {
        match pq::signer(SIG_ML_DSA_65).unwrap().signer_from_seed(bad) {
            Err(Error::InvalidLength {
                what,
                expected,
                actual,
            }) => {
                assert_eq!(what, "ML-DSA-65 seed");
                assert_eq!(expected, SEED_LEN);
                assert_eq!(actual, bad.len());
            }
            other => panic!("a {}-byte seed gave {other:?}", bad.len()),
        }
    }

    for bad in [
        &[0u8; PUBLIC_KEY_LEN - 1][..],
        &[0u8; PUBLIC_KEY_LEN + 1][..],
    ] {
        match pq::verifier(SIG_ML_DSA_65)
            .unwrap()
            .verifier_from_public_key(bad)
        {
            Err(Error::InvalidLength {
                what,
                expected,
                actual,
            }) => {
                assert_eq!(what, "ML-DSA-65 public key");
                assert_eq!(expected, PUBLIC_KEY_LEN);
                assert_eq!(actual, bad.len());
            }
            other => panic!("a {}-byte public key gave {other:?}", bad.len()),
        }
    }
}

#[test]
fn a_generated_key_pair_round_trips() {
    let generated = MlDsa65Signer::generate().unwrap();
    let msg = b"generated";

    verifier_of(&generated)
        .verify(msg, &generated.sign(msg).unwrap())
        .unwrap();

    // The seed round-trips: rebuilding from it reproduces the public key.
    let rebuilt = new_signer(&generated.to_seed()[..]);
    assert_eq!(rebuilt.encoded_public_key(), generated.encoded_public_key());
}

/// The seed leaves the signer only in a zeroizing wrapper.
///
/// The clearing itself cannot be observed without `unsafe`, which this crate
/// forbids - but the TYPE can: this binds `to_seed`'s return to `Zeroize`, so
/// a plain array in its place fails to compile rather than passing as a
/// shape. That is the pin available here, and it is what makes the `Drop`
/// inside the wrapper the thing a caller gets.
#[test]
fn the_seed_leaves_only_in_a_zeroizing_wrapper() {
    // `Zeroize` alone is not enough: a plain array and a `Vec<u8>` both
    // implement it, and neither wipes itself on drop. `ZeroizeOnDrop` is the
    // marker for "this type's `Drop` wipes", and it is what `Zeroizing`
    // carries and `Vec` does not. MUT:wipes-on-drop-not-required
    fn assert_wipes_on_drop<T: zeroize::Zeroize + zeroize::ZeroizeOnDrop>(_t: T) {}
    let signer = MlDsa65Signer::from_seed(&[9u8; 32]).unwrap();
    assert_wipes_on_drop(signer.to_seed());
}

/// Two generated keys are two different keys.
///
/// The hedged-signature test proves the RNG feeds `sign`; nothing there says
/// it feeds `generate`, and a generator wired to a constant would mint the
/// same key for every account while every other test stayed green.
///
/// MUT:generate-rng-constant - make `generate` draw a fixed seed and this
/// goes red.
#[test]
fn a_generated_key_is_fresh_each_time() {
    let a = MlDsa65Signer::generate().unwrap();
    let b = MlDsa65Signer::generate().unwrap();
    assert_ne!(
        &*a.to_seed(),
        &*b.to_seed(),
        "two generates must not share a seed"
    );
    assert_ne!(
        a.encoded_public_key(),
        b.encoded_public_key(),
        "and so must not share a public key"
    );
}
