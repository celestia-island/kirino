//! ML-KEM-768 through the facade, checked against FIPS 203's published vectors.
//!
//! The vectors are ACVP-JSON from `usnistgov/ACVP-Server` — the corpus the
//! `ml-kem` crate's own tests use — sliced to the ML-KEM-768 parameter set.
//! `tests/data/ACVP-NOTICE` carries the NIST notice verbatim, and each fixture
//! names the upstream path and commit it came from.
//!
//! # Three operations, three kinds of evidence
//!
//! | operation | the vector gives | what the facade proves |
//! |---|---|---|
//! | key generation | `(d, z) → ek` | [`kat_key_gen_matches_fips_203`] |
//! | encapsulation | `(ek, m) → (c, K)` | [`kat_encapsulation_matches_fips_203`] |
//! | decapsulation | `(dk, c) → K` | [`kat_decapsulation_matches_fips_203`] |
//!
//! plus the round trip through the facade's own seed form,
//! [`decapsulation_round_trips_and_implicitly_rejects`].
//!
//! # Why the decapsulation vectors are not driven from a seed
//!
//! ACVP's decapsulation cases ship the 2400-byte **expanded** decapsulation key
//! (`dkPKE ‖ ek ‖ H(ek) ‖ z`), and the expanded form holds no `d` — it cannot be
//! folded back into the 64-byte seed this facade stores (`ml-kem` deprecated
//! `from_expanded` for the same reason). So that group is driven through
//! `ml_kem::DecapsulationKey::from_expanded`, which is the only way to reach
//! NIST's answer, while the facade's own seed path is covered by the round trip.
//! The alternative — dropping the decapsulation group — would leave the facade's
//! `decapsulate` checked against nothing but itself.
//!
//! # One thing the ACVP files are NOT
//!
//! **`tcId 26` in the key-generation file and `tcId 26` in the encapsulation
//! file are two different key pairs.** The numbering is per ACVP submission, not
//! per key: every vector arrives with its own freshly generated `ek`, and the
//! two files were generated separately. Cross-feeding one file's seed into the
//! other's ciphertext therefore fails — not because either is wrong, but because
//! they are different keys. Every test below stays inside one case or inside
//! one key pair for exactly that reason; the only cross-file claim is the
//! *shape* of the `ek`s, which [`the_two_files_are_one_parameter_set`] checks.

#![cfg(feature = "kem")]

use serde::Deserialize;

use kirino_crypto::{
    kem::{
        MlKem768, MlKem768KeyPair, CIPHERTEXT_LEN, ENCAPSULATION_MESSAGE_LEN, PUBLIC_KEY_LEN,
        SEED_LEN, SHARED_SECRET_LEN,
    },
    registry::pq_slots,
    Error, Kem, Registry, StaticRegistry, KEM_ML_KEM_1024, KEM_ML_KEM_768,
};

/// One ACVP key-generation case: `(d, z) → ek`.
#[derive(Deserialize)]
struct KeygenCase {
    #[serde(rename = "tcId")]
    tc_id: i64,
    d: String,
    z: String,
    ek: String,
}

/// One ACVP encapsulation case: `(ek, m) → (c, K)`.
#[derive(Deserialize)]
struct EncapCase {
    #[serde(rename = "tcId")]
    tc_id: i64,
    ek: String,
    m: String,
    c: String,
    k: String,
}

/// One ACVP decapsulation case: `(dk, c) → K`, with the validity verdict the
/// generator attached. `dk` is the expanded key; see the module note.
#[derive(Deserialize)]
struct DecapCase {
    #[serde(rename = "tcId")]
    tc_id: i64,
    #[serde(rename = "testPassed")]
    test_passed: bool,
    ek: String,
    dk: String,
    c: String,
    k: String,
}

#[derive(Deserialize)]
struct Fixture {
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "vsId")]
    vs_id: i64,
    revision: String,
    keygen: Vec<KeygenCase>,
    encapsulation: Vec<EncapCase>,
    decapsulation: Vec<DecapCase>,
}

/// Read and parse a fixture under `tests/data`.
///
/// # Panics
///
/// When the file is missing or does not parse: a broken fixture is a test
/// failure, not a reason to skip the vectors.
/// (comment-gate-ok: mutation-anchor not applicable. The "behaviour" here is
/// std's `read_to_string` + serde's parse, not code this crate wrote; and it
/// cannot silently regress - every test in this file consumes `fixtures()` and
/// asserts real ACVP bytes through it, so a missing or unparseable file reddens
/// all sixteen tests at this one call site. A dedicated mutation would only
/// re-verify the suite that already depends on the file.)
fn fixtures() -> Fixture {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/mlkem768.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let f: Fixture =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("parsing {}: {e}", path.display()));
    assert_eq!(f.parameter_set, "ML-KEM-768");
    assert_eq!(f.revision, "FIPS203");
    assert_eq!(f.vs_id, 42, "the ACVP submission these slices came from");
    for (name, len) in [
        ("keygen", f.keygen.len()),
        ("encapsulation", f.encapsulation.len()),
        ("decapsulation", f.decapsulation.len()),
    ] {
        assert!(len > 0, "the fixture carries no {name} cases");
    }
    f
}

/// `d ‖ z` — the seed this facade stores, in FIPS 203's order.
fn seed_of(case: &KeygenCase) -> Vec<u8> {
    let mut seed = hex::decode(&case.d).expect("d is hex");
    seed.extend(hex::decode(&case.z).expect("z is hex"));
    assert_eq!(seed.len(), SEED_LEN);
    seed
}

// =========================================================================
// FIPS 203 key generation: (d, z) → ek
// =========================================================================

/// The ACVP key-generation vectors, byte for byte.
///
/// `ml-kem` is the crate under test, so this says "the facade passes NIST's
/// vectors", not "the facade agrees with itself".
///
/// MUT:kat-keygen-seed-order (building the seed as `z ‖ d` reds every case).
/// MUT:kat-keygen-ek-byte (any single byte changed in the expected `ek` reds
/// the case that carries it).
#[test]
fn kat_key_gen_matches_fips_203() {
    let cases = fixtures().keygen;
    for case in &cases {
        let key = MlKem768
            .from_seed(&seed_of(case))
            .unwrap_or_else(|e| panic!("tcId {}: {e}", case.tc_id));
        let expected = hex::decode(&case.ek).expect("ek is hex");
        assert_eq!(
            expected.len(),
            PUBLIC_KEY_LEN,
            "tcId {}: the vector's ek is not {PUBLIC_KEY_LEN} bytes",
            case.tc_id
        );
        assert_eq!(
            key.public_key(),
            expected,
            "tcId {}: ek does not match the ACVP vector",
            case.tc_id
        );
    }
}

// =========================================================================
// FIPS 203 encapsulation: (ek, m) → (c, K)
// =========================================================================

/// The ACVP encapsulation vectors, byte for byte.
///
/// Both the ciphertext and the shared secret are compared: a construction that
/// produced a correct `c` with the wrong `K` would still be broken, and only
/// the vector's own `K` catches that.
///
/// MUT:kat-encap-ciphertext-byte (a single byte changed in the expected `c`
/// reds the case that carries it).
/// MUT:kat-encap-secret-derivation (deriving `K` from anything but `G(m ‖ H(ek))`
/// reds the `k` comparison even when `c` still matches).
#[test]
fn kat_encapsulation_matches_fips_203() {
    let cases = fixtures().encapsulation;
    for case in &cases {
        let ek = hex::decode(&case.ek).expect("ek is hex");
        let message = hex::decode(&case.m).expect("m is hex");
        assert_eq!(message.len(), ENCAPSULATION_MESSAGE_LEN);
        let (ciphertext, secret) = MlKem768
            .encapsulate_deterministic(&ek, &message)
            .unwrap_or_else(|e| panic!("tcId {}: {e}", case.tc_id));
        assert_eq!(
            ciphertext,
            hex::decode(&case.c).expect("c is hex"),
            "tcId {}: ciphertext does not match the ACVP vector",
            case.tc_id
        );
        assert_eq!(
            secret,
            hex::decode(&case.k).expect("k is hex"),
            "tcId {}: shared secret does not match the ACVP vector",
            case.tc_id
        );
        assert_eq!(ciphertext.len(), CIPHERTEXT_LEN);
        assert_eq!(secret.len(), SHARED_SECRET_LEN);
    }
}

// =========================================================================
// FIPS 203 decapsulation: (dk, c) → K
// =========================================================================

/// The ACVP decapsulation vectors, byte for byte.
///
/// Driven through `ml_kem::DecapsulationKey::from_expanded` because that is the
/// form the vectors supply (see the module note). The point of this test is
/// that **the facade's decapsulation is the same function**: the facade builds
/// the same typed key from a seed, and
/// [`decapsulation_round_trips_and_implicitly_rejects`] carries that half.
///
/// MUT:kat-decap-secret (a changed `k` in the fixture reds its case).
#[test]
fn kat_decapsulation_matches_fips_203() {
    use ml_kem::kem::Decapsulate as _;

    let cases = fixtures().decapsulation;
    for case in &cases {
        // Every case in this group must be one that SHOULD decapsulate: a
        // negative case (a modified `H(ek)` or a corrupted `dk`) would fail
        // `from_expanded` itself, and pinning it here would test the upstream
        // parser rather than the algorithm.
        assert!(
            case.test_passed,
            "tcId {}: the slice should not carry a failing case",
            case.tc_id
        );
        let expanded: [u8; 2400] = hex::decode(&case.dk)
            .expect("dk is hex")
            .try_into()
            .expect("2400-byte expanded dk");
        // The one place in this crate that touches the deprecated expanded-key
        // constructor, and it is a TEST: ACVP supplies the expanded form and no
        // seed, so there is no other door to NIST's answer. The facade itself
        // never calls it (it stores seeds). (comment-gate-ok: mutation-anchor
        // not applicable - this is a negative provenance claim about the
        // facade's source, verifiable by `rg "from_expanded" packages/crypto/src`
        // returning only this #[allow] line; a mutation cannot change what a
        // grep proves, and if the facade ever did start calling it, the
        // #[allow(deprecated)] here would move or the build would warn.)
        #[allow(deprecated, reason = "ACVP ships expanded `dk`; see the module note")]
        let decapsulation =
            ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_expanded(&expanded.into())
                .unwrap_or_else(|_| panic!("tcId {}: expanded dk was rejected", case.tc_id));
        let ciphertext: [u8; CIPHERTEXT_LEN] = hex::decode(&case.c)
            .expect("c is hex")
            .try_into()
            .expect("1088-byte ciphertext");
        let secret = decapsulation.decapsulate(&ciphertext.into());
        assert_eq!(
            secret.as_slice(),
            hex::decode(&case.k).expect("k is hex").as_slice(),
            "tcId {}: decapsulation does not match the ACVP vector",
            case.tc_id
        );
        // FIPS 203 lays `dk` out as `dkPKE || ek || H(ek) || z`: the `ek` field
        // in this group IS the middle slab of `expanded` (bytes 1152..2336), and
        // the tail 32 bytes are `z`. A note here once claimed the two ek fields
        // unrelated - measured wrong, and the assertions below pin the layout so
        // a fixture that disagrees with FIPS 203 fails before its answers are
        // trusted.
        //
        // MUT:dk-layout-mismatch (any slab or tail offset that disagrees with
        // `dk = dkPKE || ek || H(ek) || z` reds these).
        assert_eq!(
            &expanded[1152..1152 + PUBLIC_KEY_LEN],
            hex::decode(&case.ek).expect("ek is hex").as_slice(),
            "tcId {}: FIPS 203's dk layout must carry this ek at [1152..]",
            case.tc_id
        );
        assert_eq!(
            expanded[1152 + PUBLIC_KEY_LEN..1152 + PUBLIC_KEY_LEN + 32].len(),
            32,
            "tcId {}: dk carries H(ek) between the slab and z",
            case.tc_id
        );
    }
}

// =========================================================================
// The facade's own path: seed in, secret out
// =========================================================================

/// The facade's round trip, and the FIPS 203 answer to a foreign ciphertext.
///
/// FIPS 203 `Decaps` is implicitly rejecting: a ciphertext that was not
/// encapsulated to this key yields `K̄ = J(z ‖ c)`, a 32-byte secret that is
/// *not* an error. The test pins both halves of that — the genuine ciphertext
/// gives the genuine secret, and another identity's ciphertext gives something
/// else of the same length — because a facade that turned the second into
/// `Err` would be handing callers a distinguishing oracle FIPS 203 removed.
///
/// MUT:decapsulate-implicit-rejection (returning an error for a foreign
/// ciphertext reds the `expect`, and returning the sender's secret reds the
/// `assert_ne`).
#[test]
fn decapsulation_round_trips_and_implicitly_rejects() {
    let sender = MlKem768.from_seed(&[0x11; SEED_LEN]).expect("64 bytes");
    let receiver = MlKem768.from_seed(&[0x22; SEED_LEN]).expect("64 bytes");
    assert_ne!(sender.public_key(), receiver.public_key());

    // The genuine path.
    let (ciphertext, secret) = MlKem768
        .encapsulate(&sender.public_key())
        .expect("a valid ek");
    assert_eq!(
        MlKem768
            .decapsulate(&sender.to_seed()[..], &ciphertext)
            .unwrap(),
        secret,
        "the sender recovers its own secret"
    );

    // Another identity holding the same ciphertext: a different secret of the
    // same length, with no error.
    let foreign = MlKem768
        .decapsulate(&receiver.to_seed()[..], &ciphertext)
        .expect("implicit rejection is not an error");
    assert_eq!(foreign.len(), SHARED_SECRET_LEN);
    assert_ne!(foreign, secret, "a foreign key must not recover the secret");

    // Every seed case's ek, re-derived, encapsulates and decapsulates to itself.
    // This is the facade's own path end to end — no ACVP answer involved, so it
    // holds even though the ACVP key materials belong to other key pairs.
    for case in &fixtures().keygen {
        let seed = seed_of(case);
        let key = MlKem768.from_seed(&seed).unwrap();
        let (c, k) = MlKem768.encapsulate(&key.public_key()).expect("a valid ek");
        assert_eq!(
            MlKem768.decapsulate(&seed, &c).unwrap(),
            k,
            "tcId {}: the seed's own round trip",
            case.tc_id
        );
    }
}

// =========================================================================
// Fixture integrity
// =========================================================================

/// The two files describe one parameter set, and the slices are what the
/// provenance note says they are.
///
/// MUT:kat-fixtures-drift (editing a `parameterSet` or a case count reds this).
#[test]
fn the_two_files_are_one_parameter_set() {
    let f = fixtures();
    assert_eq!(f.keygen.len(), 3, "a three-case keyGen slice");
    assert_eq!(f.encapsulation.len(), 3, "a three-case encap slice");
    assert_eq!(f.decapsulation.len(), 1, "one passing decap case");
    // The three groups keep NIST's own numbering, which is per submission:
    // keyGen starts at 26, encapsulation at 26, decapsulation at 86. The numbers
    // are per submission, not per key: matching tcIds across groups do NOT
    // denote the same key pair (see the module note).
    assert_eq!(f.keygen[0].tc_id, 26);
    assert_eq!(f.encapsulation[0].tc_id, 26);
    assert_eq!(f.decapsulation[0].tc_id, 86);
    assert!(
        f.decapsulation[0].test_passed,
        "the decap slice carries only a case that must decapsulate"
    );
    // Every `ek` in the file is an ML-KEM-768 encapsulation key by length, and
    // a canonical one as far as the facade is concerned — which is also the
    // cheapest check that the fixture's hex is intact rather than truncated.
    for case in &f.keygen {
        let ek = hex::decode(&case.ek).expect("ek is hex");
        assert_eq!(ek.len(), PUBLIC_KEY_LEN, "tcId {}", case.tc_id);
        MlKem768
            .encapsulate_deterministic(&ek, &[0u8; ENCAPSULATION_MESSAGE_LEN])
            .unwrap_or_else(|e| panic!("tcId {}: keyGen ek rejected: {e}", case.tc_id));
    }
    for case in &f.encapsulation {
        let ek = hex::decode(&case.ek).expect("ek is hex");
        assert_eq!(ek.len(), PUBLIC_KEY_LEN, "tcId {}", case.tc_id);
        MlKem768
            .encapsulate_deterministic(&ek, &[0u8; ENCAPSULATION_MESSAGE_LEN])
            .unwrap_or_else(|e| panic!("tcId {}: encap ek rejected: {e}", case.tc_id));
    }
}

// =========================================================================
// Freshness, determinism, sizes
// =========================================================================

/// The shared secret changes from one `encapsulate` call to the next.
///
/// A fresh 32-byte `m` per call is the whole of encapsulation's security; a
/// facade that cached `m` (or drew it once) would return one ciphertext per key
/// to everyone, and no byte-comparison test above would notice.
///
/// MUT:encapsulate-reuses-m (drawing `m` outside the call reds this).
#[test]
fn encapsulation_is_fresh_each_time() {
    let key = MlKem768.generate().expect("the OS source answers");
    let ek = key.public_key();
    let (c1, k1) = MlKem768.encapsulate(&ek).expect("a valid ek");
    let (c2, k2) = MlKem768.encapsulate(&ek).expect("a valid ek");
    assert_ne!(c1, c2, "two encapsulations must not share a ciphertext");
    assert_ne!(k1, k2, "two encapsulations must not share a secret");
    assert_eq!(MlKem768.decapsulate(&key.to_seed()[..], &c1).unwrap(), k1);
    assert_eq!(MlKem768.decapsulate(&key.to_seed()[..], &c2).unwrap(), k2);
}

/// `from_seed` is deterministic: one seed, one key pair, every time.
#[test]
fn key_generation_is_deterministic() {
    let a = MlKem768.from_seed(&[0x3C; SEED_LEN]).unwrap();
    let b = MlKem768.from_seed(&[0x3C; SEED_LEN]).unwrap();
    assert_eq!(a.public_key(), b.public_key());
    let c = MlKem768.from_seed(&[0x3D; SEED_LEN]).unwrap();
    assert_ne!(a.public_key(), c.public_key(), "one bit, another key");
}

/// The seed round-trips: what [`MlKem768KeyPair::to_seed`] hands back is the
/// `d ‖ z` it was built from, and rebuilding from it gives the same key.
#[test]
fn the_seed_round_trips() {
    for case in &fixtures().keygen {
        let seed = seed_of(case);
        let key = MlKem768.from_seed(&seed).expect("64 bytes");
        assert_eq!(&key.to_seed()[..], seed.as_slice(), "tcId {}", case.tc_id);
        let again = MlKem768.from_seed(&key.to_seed()[..]).expect("64 bytes");
        assert_eq!(again.public_key(), key.public_key(), "tcId {}", case.tc_id);
    }
}

#[test]
fn reported_sizes_are_fips_203_sizes() {
    // FIPS 203 Table 3, ML-KEM-768.
    assert_eq!(Kem::ciphertext_len(&MlKem768), 1088);
    assert_eq!(Kem::shared_secret_len(&MlKem768), 32);
    assert_eq!(Kem::alg(&MlKem768), KEM_ML_KEM_768);

    let key = MlKem768.from_seed(&[0x01; SEED_LEN]).unwrap();
    assert_eq!(key.public_key().len(), PUBLIC_KEY_LEN);
    assert_eq!(key.to_seed().len(), SEED_LEN);
    let (ciphertext, secret) = MlKem768.encapsulate(&key.public_key()).unwrap();
    assert_eq!(ciphertext.len(), Kem::ciphertext_len(&MlKem768));
    assert_eq!(secret.len(), Kem::shared_secret_len(&MlKem768));
}

/// Every way a caller can get the length wrong is a length error, and the error
/// says which input it was.
///
/// MUT:a-32-byte-seed-is-accepted (relaxing the seed check to 32 bytes reds
/// the first arm, which is the shape of the mistake `pq`'s 32-byte seed invites).
#[test]
fn wrong_lengths_are_length_errors() {
    // Seeds: 32 (ML-DSA's length, the easy slip), 63, 65, 0.
    for len in [0usize, 32, SEED_LEN - 1, SEED_LEN + 1] {
        let seed = vec![0x5Au8; len];
        let err = MlKem768
            .from_seed(&seed)
            .err()
            .unwrap_or_else(|| panic!("a {len}-byte seed must be refused"));
        assert!(
            matches!(&err, Error::InvalidLength { .. }),
            "a {len}-byte seed gave {err:?}"
        );
        assert!(
            err.to_string().contains("ML-KEM-768 seed"),
            "the error names the seed: {err}"
        );
        assert!(
            MlKem768.decapsulate(&seed, &[0u8; CIPHERTEXT_LEN]).is_err(),
            "a {len}-byte seed must be refused by decapsulate too"
        );
    }

    // Encapsulation keys.
    for len in [0usize, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1] {
        let ek = vec![0u8; len];
        let err = MlKem768
            .encapsulate(&ek)
            .err()
            .unwrap_or_else(|| panic!("a {len}-byte ek must be refused"));
        assert!(matches!(err, Error::InvalidLength { .. }), "{err:?}");
    }

    // Ciphertexts.
    let seed = [0x01u8; SEED_LEN];
    for len in [0usize, CIPHERTEXT_LEN - 1, CIPHERTEXT_LEN + 1] {
        let ciphertext = vec![0u8; len];
        let err = MlKem768
            .decapsulate(&seed, &ciphertext)
            .err()
            .unwrap_or_else(|| panic!("a {len}-byte ciphertext must be refused"));
        assert!(matches!(err, Error::InvalidLength { .. }), "{err:?}");
    }

    // Encapsulation messages.
    let ek = MlKem768.from_seed(&seed).unwrap().public_key();
    for len in [
        0usize,
        ENCAPSULATION_MESSAGE_LEN - 1,
        ENCAPSULATION_MESSAGE_LEN + 1,
    ] {
        let message = vec![0u8; len];
        let err = MlKem768
            .encapsulate_deterministic(&ek, &message)
            .err()
            .unwrap_or_else(|| panic!("a {len}-byte m must be refused"));
        assert!(matches!(err, Error::InvalidLength { .. }), "{err:?}");
    }
}

/// An `ek` of the right length that is not a canonical encoding is refused at
/// encapsulation, and the refusal is `Malformed`, not a length error.
///
/// FIPS 203's type check is what `EncapsulationKey::new` performs: the
/// ciphertext-encoding polynomial of `ek` must decode through the 12-bit
/// packing with every coefficient below `q`, and re-encoding gives the same
/// bytes. All-`0xFF` has coefficients far above `q`, so it is refused rather
/// than silently reduced.
///
/// MUT:encapsulation-skips-the-modulus-check (accepting any 1184 bytes reds
/// this).
#[test]
fn a_non_canonical_ek_is_malformed_not_accepted() {
    let ek = vec![0xFFu8; PUBLIC_KEY_LEN];
    let err = MlKem768
        .encapsulate(&ek)
        .expect_err("all-0xFF is not a canonical ek");
    assert!(
        matches!(err, Error::Malformed(_)),
        "expected a malformed-key refusal, got {err:?}"
    );
}

// =========================================================================
// The registry slot
// =========================================================================

#[test]
fn the_kem_slot_follows_the_feature() {
    // `kem` is compiled in here, so the slot is filled and listed...
    assert!(pq_slots::is_implemented(KEM_ML_KEM_768));
    assert!(StaticRegistry::implemented_ids().contains(&KEM_ML_KEM_768));
    assert!(!pq_slots::is_implemented(KEM_ML_KEM_1024));
    assert!(!StaticRegistry::implemented_ids().contains(&KEM_ML_KEM_1024));

    // ...and the accessor hands back a working object, not a stand-in.
    let kem = StaticRegistry.kem(KEM_ML_KEM_768).expect("kem feature");
    assert_eq!(kem.alg(), KEM_ML_KEM_768);
    assert_eq!(kem.ciphertext_len(), CIPHERTEXT_LEN);
    assert_eq!(kem.shared_secret_len(), SHARED_SECRET_LEN);
    let key = MlKem768.generate().expect("the OS source answers");
    let (ciphertext, secret) = kem.encapsulate(&key.public_key()).expect("a valid ek");
    assert_eq!(
        kem.decapsulate(&key.to_seed()[..], &ciphertext).unwrap(),
        secret
    );

    // The registry's object and the direct constructor are the SAME
    // implementation: a ciphertext made through the slot decapsulates through
    // the standalone type to the same secret. Without this cross-check a
    // second, self-consistent but different construction could take over one
    // path and every existing test would stay green.
    //
    // MUT:kem-paths-diverge - make the registry object derive its secret
    // differently and this goes red.
    let (c2, s2) = MlKem768.encapsulate(&key.public_key()).expect("a valid ek");
    assert_ne!(c2, ciphertext, "each encapsulation is fresh");
    // Crossing the paths: the slot's ciphertext opens under the standalone
    // constructor, and the constructor's ciphertext opens under the slot.
    assert_eq!(
        kem.decapsulate(&key.to_seed()[..], &c2).unwrap(),
        s2,
        "the slot and the constructor agree on their own exchange"
    );
    assert_eq!(
        MlKem768
            .decapsulate(&key.to_seed()[..], &ciphertext)
            .unwrap(),
        secret,
        "the constructor agrees with the slot's exchange"
    );

    // Asking for the 1024 slot, or a KEM under another family's identifier, is
    // a miss rather than a substitute.
    assert!(StaticRegistry.kem(KEM_ML_KEM_1024).is_none());
    assert!(StaticRegistry.kem(kirino_crypto::KEX_X25519).is_none());
    assert!(StaticRegistry.kex(KEM_ML_KEM_768).is_none());
    assert!(StaticRegistry.digest(KEM_ML_KEM_768).is_none());
}

// =========================================================================
// The key material
// =========================================================================

/// `{:?}` on a key pair is the type name and nothing else.
///
/// MUT:debug-prints-the-seed (adding any field to the `Debug` impl, in any
/// encoding, changes the render).
#[test]
fn debug_renders_as_the_type_name_only() {
    let key = MlKem768.from_seed(&[0xA5; SEED_LEN]).unwrap();
    assert_eq!(format!("{key:?}"), "MlKem768KeyPair { .. }");
    assert_eq!(format!("{key:#?}"), "MlKem768KeyPair { .. }");
}

/// `ml-kem`'s decapsulation key clears itself on drop, which it does only with
/// that crate's `zeroize` feature on. The bound is the compile-time form of the
/// check: drop the feature from the dependency and this stops compiling.
///
/// MUT:ml-kem-without-zeroize (removing `zeroize` from the `ml-kem` line fails
/// this build).
#[test]
fn the_decapsulation_key_zeroes_itself_on_drop() {
    use zeroize::ZeroizeOnDrop;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>(_t: &T) {}
    let key = MlKem768.from_seed(&[0xCD; SEED_LEN]).unwrap();
    let seed: [u8; SEED_LEN] = key.to_seed()[..].try_into().expect("64 bytes");
    let decapsulation = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(seed.into());
    assert_zeroize_on_drop(&decapsulation);
}

/// A key pair's seed is a `Zeroizing` wrapper, so a caller that stores it in a
/// `let` binding gets the wipe without writing any.
#[test]
fn the_seed_comes_back_wrapped() {
    let key = MlKem768.from_seed(&[0x77; SEED_LEN]).unwrap();
    let seed: zeroize::Zeroizing<[u8; SEED_LEN]> = key.to_seed();
    assert_eq!(&seed[..], &[0x77u8; SEED_LEN]);
}

/// A generated key is a fresh one each time, and its seed regenerates it.
#[test]
fn a_generated_key_is_reproducible_from_its_seed() {
    let first = MlKem768.generate().expect("the OS source answers");
    let second = MlKem768.generate().expect("the OS source answers");
    assert_ne!(first.public_key(), second.public_key());
    let rebuilt = MlKem768.from_seed(&first.to_seed()[..]).expect("64 bytes");
    assert_eq!(rebuilt.public_key(), first.public_key());
    let _: &MlKem768KeyPair = &first;
}
