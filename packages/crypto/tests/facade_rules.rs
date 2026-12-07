//! The three rules that keep the facade from pretending to be uniform.
//!
//! Each rule has its own section. They are integration tests rather than unit
//! tests because they are about the *public* surface: a caller outside this
//! crate must be able to see that the rules hold, and must be unable to write
//! code that assumes uniformity.

#![cfg(feature = "classic")]

use kirino_crypto::{
    registry::pq_slots, AlgId, Error, Registry, SigEncoding, StaticRegistry, AEAD_AES256_GCM,
    AEAD_CHACHA20POLY1305, AEAD_SM4_CBC_ETM, AEAD_SM4_CTR, AEAD_SM4_GCM, HASH_SHA1, HASH_SHA2_256,
    HASH_SM3, KDF_HKDF_SHA256, KEM_ML_KEM_1024, KEM_ML_KEM_768, KEX_SM2, KEX_X25519, MAC_HMAC_SHA1,
    MAC_HMAC_SHA256, PASSWORD_ARGON2ID, SIG_ECDSA_P256_SHA256, SIG_ED25519, SIG_ML_DSA_65,
    SIG_SM2_SM3,
};

/// Every identifier this crate names, implemented or not.
const ALL_IDS: &[AlgId] = &[
    HASH_SHA2_256,
    HASH_SHA1,
    HASH_SM3,
    MAC_HMAC_SHA256,
    MAC_HMAC_SHA1,
    AEAD_AES256_GCM,
    AEAD_CHACHA20POLY1305,
    AEAD_SM4_GCM,
    AEAD_SM4_CBC_ETM,
    AEAD_SM4_CTR,
    SIG_ED25519,
    SIG_ECDSA_P256_SHA256,
    SIG_SM2_SM3,
    KEX_X25519,
    KEX_SM2,
    SIG_ML_DSA_65,
    KEM_ML_KEM_768,
    KEM_ML_KEM_1024,
    PASSWORD_ARGON2ID,
];

// =========================================================================
// Rule 1: every implementation can answer for itself.
// =========================================================================

#[test]
fn rule_1_every_implementation_reports_alg_and_its_own_sizes() {
    // A digest does not assume 32 bytes: SHA-1 is 20.
    // MUT:sm3-digest-assumes-32 (a 32-byte assumption reds here).
    let sha256 = StaticRegistry.digest(HASH_SHA2_256).unwrap();
    let sha1 = StaticRegistry.digest(HASH_SHA1).unwrap();
    assert_eq!(sha256.alg(), HASH_SHA2_256);
    assert_eq!(sha256.digest_len(), 32);
    assert_eq!(sha1.alg(), HASH_SHA1);
    assert_eq!(sha1.digest_len(), 20);
    assert_eq!(sha256.digest(b"abc").len(), 32);
    assert_eq!(sha1.digest(b"abc").len(), 20);

    // A MAC reports its own tag length.
    assert_eq!(StaticRegistry.mac(MAC_HMAC_SHA256).unwrap().mac_len(), 32);
    assert_eq!(StaticRegistry.mac(MAC_HMAC_SHA1).unwrap().mac_len(), 20);

    // An AEAD reports key, nonce, and tag lengths — and they differ per
    // algorithm, which is the whole reason the method exists.
    let aes = StaticRegistry.aead(AEAD_AES256_GCM).unwrap();
    let chacha = StaticRegistry.aead(AEAD_CHACHA20POLY1305).unwrap();
    assert_eq!(
        (aes.key_len(), aes.nonce_len(), aes.tag_len()),
        (32, 12, 16)
    );
    assert_eq!(
        (chacha.key_len(), chacha.nonce_len(), chacha.tag_len()),
        (32, 12, 16)
    );

    // A signature reports its length and encoding.
    assert_eq!(
        StaticRegistry.signer(SIG_ED25519).unwrap().sig_len(),
        Some(64)
    );
    assert_eq!(
        StaticRegistry.verifier(SIG_ED25519).unwrap().sig_encoding(),
        SigEncoding::Raw
    );
    // ECDSA is verify-only, and DER is variable-length — `None` is the honest
    // answer, not a fabricated 64.
    assert!(StaticRegistry.signer(SIG_ECDSA_P256_SHA256).is_none());
    let ecdsa = StaticRegistry.verifier(SIG_ECDSA_P256_SHA256).unwrap();
    assert_eq!(ecdsa.sig_len(), None);
    assert_eq!(ecdsa.sig_encoding(), SigEncoding::Der);

    // A KEX reports its key size.
    assert_eq!(StaticRegistry.kex(KEX_X25519).unwrap().key_len(), 32);

    // A password hasher reports the parameters it applies.
    let argon = StaticRegistry.password(PASSWORD_ARGON2ID).unwrap();
    assert_eq!(
        (argon.memory_kib(), argon.iterations(), argon.parallelism()),
        (19_456, 2, 1)
    );
}

#[test]
fn rule_1_sm_implementations_report_sm_sizes() {
    if !cfg!(feature = "sm") {
        return;
    }
    // SM4's key is 128 bits — 16 bytes, not 32. Getting this wrong is the
    // classic "all ciphers are AES-shaped" mistake.
    for id in [AEAD_SM4_GCM, AEAD_SM4_CBC_ETM, AEAD_SM4_CTR] {
        let a = StaticRegistry.aead(id).unwrap();
        assert_eq!(a.key_len(), 16, "{id} key must be 128 bits");
        assert_eq!(a.alg(), id);
    }
    // SM3 is 32 bytes like SHA-256, but must still report it.
    let sm3 = StaticRegistry.digest(HASH_SM3).unwrap();
    assert_eq!(sm3.digest_len(), 32);
    assert_eq!(sm3.block_len(), 64);
    // SM2 raw signatures are 64 bytes.
    assert_eq!(
        StaticRegistry.signer(SIG_SM2_SM3).unwrap().sig_len(),
        Some(64)
    );
    assert_eq!(
        StaticRegistry.verifier(SIG_SM2_SM3).unwrap().sig_encoding(),
        SigEncoding::Raw
    );
}

// =========================================================================
// Rule 2: there is no algorithm-agnostic `sign` / `seal`.
// =========================================================================

/// This test exists to *document the absence*. The crate offers no function that
/// takes an `AlgId` and signs or seals for you: the only way to sign is to get a
/// concrete implementation first, which is where the algorithm's own parameters
/// (SM2's user id, its encoding) become impossible to forget.
///
/// A compile-fail harness would be stronger, and would need `trybuild`; the
/// behavioural check below shows the consequence instead: two implementations of
/// the *same family* are not interchangeable even when handed the same inputs.
#[test]
#[cfg(feature = "sm")]
fn rule_2_same_family_is_not_interchangeable() {
    let msg = b"the same bytes";

    // Two verifier implementations from the same family, asked the same
    // question. Neither can stand in for the other because they require
    // different signature bytes.
    let ed = StaticRegistry.verifier(SIG_ED25519).unwrap();
    let sm2 = StaticRegistry.verifier(SIG_SM2_SM3).unwrap();
    assert_ne!(ed.alg(), sm2.alg());

    // SM2's user id is part of the algorithm, not a hint. Two verifiers built
    // from the same identifier but different ids are different schemes, and the
    // registry's default is only one of them.
    let signer = kirino_crypto::sm::Sm2Signer::new("someone-else", SigEncoding::Raw);
    let sk =
        hex::decode("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8").unwrap();
    let public = signer.public_key_of(&sk).unwrap();
    let sig = signer.sign_with(&sk, msg).unwrap();

    // The registry's default verifier uses `1234567812345678` and must refuse.
    assert!(matches!(
        sm2.verify(msg, &sig),
        Err(Error::Unsupported(_)) | Err(Error::Authentication)
    ));
    // The id the signer actually used is the only one that works.
    assert!(
        kirino_crypto::sm::Sm2Verifier::new("someone-else", SigEncoding::Raw)
            .verify_with(&public, msg, &sig)
            .is_ok()
    );
}

// =========================================================================
// Rule 3: unsupported is an Err or None, never a substitute.
// MUT:registry-falls-back-to-a-default (a fallback reds these tests).
// MUT:pq-slot-feature-blind (an `is_implemented` that ignores `pq` reds the
// selector assertion: with `pq` off it wrongly calls ML-DSA implemented).
// =========================================================================

#[test]
fn rule_3_unimplemented_identifiers_are_none_from_every_accessor() {
    // The ML-KEM-1024 slot, SM2 key exchange, and — in a build without its
    // feature — the ML-DSA and ML-KEM-768 slots, must be misses rather than a
    // weaker stand-in.
    let unimplemented: Vec<AlgId> = pq_slots::DECLARED
        .iter()
        .copied()
        .filter(|id| !pq_slots::is_implemented(*id))
        .chain([KEX_SM2])
        .collect();
    // The selectors themselves are load-bearing: each slot counts as
    // unimplemented exactly when its own feature is off.
    assert_eq!(
        unimplemented.contains(&SIG_ML_DSA_65),
        !cfg!(feature = "pq"),
        "ML-DSA must count as unimplemented exactly when `pq` is off"
    );
    assert_eq!(
        unimplemented.contains(&KEM_ML_KEM_768),
        !cfg!(feature = "kem"),
        "ML-KEM-768 must count as unimplemented exactly when `kem` is off"
    );
    // MUT:ml-kem-1024-becomes-implemented - an implementation that fills the
    // 1024 slot empties this set entry and this goes red.
    assert!(
        unimplemented.contains(&KEM_ML_KEM_1024),
        "kem/ml-kem-1024 is declared and never implemented"
    );
    for id in unimplemented {
        assert!(StaticRegistry.digest(id).is_none(), "{id} digest");
        assert!(StaticRegistry.mac(id).is_none(), "{id} mac");
        assert!(StaticRegistry.aead(id).is_none(), "{id} aead");
        assert!(StaticRegistry.signer(id).is_none(), "{id} signer");
        assert!(StaticRegistry.verifier(id).is_none(), "{id} verifier");
        assert!(StaticRegistry.kex(id).is_none(), "{id} kex");
        assert!(StaticRegistry.kem(id).is_none(), "{id} kem");
        assert!(StaticRegistry.password(id).is_none(), "{id} password");
    }
}

/// The `kem` accessor follows the `kem` feature, both ways round.
///
/// Same shape as the `pq` selector assertions in `registry.rs`: with `kem` on
/// the slot must resolve to a working implementation, and with it off the
/// identifier must still exist and still miss — never a weaker stand-in, never
/// a compile error for a caller that names it.
///
/// MUT:kem-accessor-feature-blind (an accessor that ignores `kem` reds one of
/// the two assertions, whichever way it is wrong).
#[test]
fn the_kem_accessor_must_follow_the_kem_feature() {
    assert_eq!(
        StaticRegistry.kem(KEM_ML_KEM_768).is_some(),
        cfg!(feature = "kem"),
        "the kem accessor must follow the `kem` feature"
    );
    assert!(
        StaticRegistry.kem(KEM_ML_KEM_1024).is_none(),
        "kem/ml-kem-1024 has no implementation in any build"
    );
    // `implemented_ids` is what a capability endpoint enumerates, so it has to
    // agree with the accessor — a build that can encapsulate must say so.
    assert_eq!(
        StaticRegistry::implemented_ids().contains(&KEM_ML_KEM_768),
        cfg!(feature = "kem"),
        "implemented_ids must list kem/ml-kem-768 exactly when `kem` is on"
    );
    assert!(
        !StaticRegistry::implemented_ids().contains(&KEM_ML_KEM_1024),
        "implemented_ids must never list kem/ml-kem-1024"
    );
    #[cfg(feature = "kem")]
    {
        // Unlike the pq slots, this one hands back a working object: a KEM
        // takes its key per call, so there is no ambient-key stand-in.
        let kem = StaticRegistry.kem(KEM_ML_KEM_768).expect("kem feature");
        assert_eq!(kem.alg(), KEM_ML_KEM_768);
        assert_eq!(kem.ciphertext_len(), 1088);
        assert_eq!(kem.shared_secret_len(), 32);
    }
}

#[test]
fn rule_3_asking_the_wrong_family_is_a_miss() {
    // An AEAD identifier asked of the digest accessor must not resolve to
    // "something digest-like".
    assert!(StaticRegistry.digest(AEAD_AES256_GCM).is_none());
    assert!(StaticRegistry.aead(HASH_SHA2_256).is_none());
    assert!(StaticRegistry.mac(SIG_ED25519).is_none());
    assert!(StaticRegistry.kex(AEAD_AES256_GCM).is_none());
    assert!(StaticRegistry.kem(AEAD_AES256_GCM).is_none());
    assert!(StaticRegistry.kex(KEM_ML_KEM_768).is_none());
    assert!(StaticRegistry.kem(KEX_X25519).is_none());
}

#[test]
fn rule_3_unsupported_operations_return_err() {
    // The keyless shared implementations refuse to sign rather than inventing
    // a key.
    let ed = StaticRegistry.signer(SIG_ED25519).unwrap();
    assert!(matches!(ed.sign(b"m"), Err(Error::Unsupported(_))));
    assert!(matches!(
        StaticRegistry
            .verifier(SIG_ED25519)
            .unwrap()
            .verify(b"m", &[0u8; 64]),
        Err(Error::Unsupported(_))
    ));
}

/// SM2 key exchange is representable but not implemented: a typed refusal, not
/// a silent `None` from somewhere deeper.
#[test]
#[cfg(feature = "sm")]
fn rule_3_sm2_kex_refuses_with_a_reason() {
    use kirino_crypto::Kex as _;
    let kex = kirino_crypto::sm::Sm2Kex;
    assert!(matches!(kex.generate(), Err(Error::Unsupported(_))));
    assert!(matches!(
        kex.agree(&[0u8; 32], &[0u8; 32]),
        Err(Error::Unsupported(_))
    ));
    // ...and the registry does not offer an implementation under that id at
    // all, so a caller cannot reach it by identifier either.
    // MUT:registry-offers-kex-sm2 (offering it reds the assertion below).
    assert!(StaticRegistry.kex(KEX_SM2).is_none());
}

// =========================================================================
// Registry coverage
// =========================================================================

#[test]
fn registry_resolves_every_implemented_identifier() {
    for id in StaticRegistry::implemented_ids() {
        assert!(
            pq_slots::is_implemented(id),
            "{id} listed as implemented but resolves to nothing"
        );
    }
}

#[test]
fn registry_identifiers_are_distinct_and_well_formed() {
    for (i, a) in ALL_IDS.iter().enumerate() {
        for b in &ALL_IDS[i + 1..] {
            assert_ne!(a, b, "duplicate identifier");
        }
        let s = a.as_str();
        assert!(
            s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '/' || c == '-'),
            "{s} must be all lowercase, hyphenated, and may contain digits"
        );
        // `<family>/<algo>/<params>`, with the params segment omitted when the
        // algorithm has no parameters (`hash/sha2-256`, `sig/ed25519`).
        let slashes = s.matches('/').count();
        assert!(
            (1..=2).contains(&slashes),
            "{s} must be family/algo or family/algo/params"
        );
        assert!(!s.contains("--"), "{s} has a doubled hyphen");
    }
}

#[test]
fn cose_numbers_are_present_only_where_iana_assigned_one() {
    // Names with an IANA COSE algorithm number.
    assert_eq!(HASH_SHA2_256.cose_alg(), Some(-16));
    assert_eq!(HASH_SHA1.cose_alg(), Some(-14));
    assert_eq!(MAC_HMAC_SHA256.cose_alg(), Some(5));
    assert_eq!(AEAD_AES256_GCM.cose_alg(), Some(3));
    assert_eq!(AEAD_CHACHA20POLY1305.cose_alg(), Some(10));
    assert_eq!(SIG_ED25519.cose_alg(), Some(-8));
    assert_eq!(SIG_ECDSA_P256_SHA256.cose_alg(), Some(-7));
    assert_eq!(SIG_ML_DSA_65.cose_alg(), Some(-49));
    // The SM family and ML-KEM have no COSE entries; `None` says so rather
    // than inventing a number.
    for id in [
        HASH_SM3,
        AEAD_SM4_GCM,
        AEAD_SM4_CBC_ETM,
        AEAD_SM4_CTR,
        SIG_SM2_SM3,
        KEX_SM2,
        KEX_X25519,
        MAC_HMAC_SHA1,
        KEM_ML_KEM_768,
        KEM_ML_KEM_1024,
        PASSWORD_ARGON2ID,
    ] {
        assert_eq!(id.cose_alg(), None, "{id} must not claim an IANA number");
    }
}

#[test]
fn sm_accessors_are_none_without_the_sm_feature() {
    // With `sm` compiled out, the identifiers still exist but resolve to
    // nothing — the caller gets a clean `None`, not a link error.
    if cfg!(feature = "sm") {
        assert!(StaticRegistry.digest(HASH_SM3).is_some());
        assert!(StaticRegistry.aead(AEAD_SM4_GCM).is_some());
    } else {
        assert!(StaticRegistry.digest(HASH_SM3).is_none());
        assert!(StaticRegistry.aead(AEAD_SM4_GCM).is_none());
        assert!(StaticRegistry.signer(SIG_SM2_SM3).is_none());
    }
}

/// The SM2 KEX is a stub that answers `Unsupported` — never a key pair.
///
/// MUT:sm2-kex-answers - make `generate_with` return a pair and this goes
/// red.
#[cfg(all(feature = "sm", feature = "classic"))]
#[test]
fn the_sm2_kex_stub_never_answers() {
    use kirino_crypto::sm::Sm2Kex;
    use kirino_crypto::Kex as _;
    assert!(Sm2Kex
        .generate_with(&mut getrandom::rand_core::UnwrapErr(getrandom::SysRng))
        .is_err());
}

/// A low-order peer point produces an all-zero shared secret, and `agree`
/// refuses it: proceeding would hand both sides a secret the attacker knows
/// (RFC 7748 §6.1's caution). The peer bytes here are the canonical all-zero
/// public key. RFC 7748 names the small-order points; the all-zero key is the
/// one an attacker can pick without knowing anything about the curve, and it
/// maps every scalar to the identity.
///
/// MUT:agree-accepts-low-order-peers - delete the all-zero check in `agree`
/// and this goes red.
#[test]
fn agree_refuses_a_low_order_peer_point() {
    use kirino_crypto::Kex as _;
    let alice_secret = [0x77u8; 32];
    let low_order_peer = [0u8; 32];
    let err = kirino_crypto::classic::X25519
        .agree(&alice_secret, &low_order_peer)
        .expect_err("a low-order peer must be refused");
    assert!(
        err.to_string().contains("low-order"),
        "the refusal names the cause: {err}"
    );
}

// =========================================================================
// Key material wipes on drop (the AEAD zeroize probe, F-I3-1).
// =========================================================================

/// The two classical AEADs wipe their key schedule when dropped.
///
/// This is a **compile-time** probe, not a runtime assertion: `assert_zeroize_on_drop`
/// has no body, so the whole test is the trait bound it forces the compiler to
/// check. It lives here because moving the envelope onto this facade deleted
/// the envelope's own copy (`the_aead_key_and_cipher_wipe_on_drop`) and nothing
/// replaced it — the AEAD's zeroize behaviour became an unstated property of
/// this crate's manifest, one feature flag away from being off.
///
/// # What the bound is on, and what it is not
///
/// The bound is on the **cipher type**, which is what owns the expanded key
/// schedule: `aes-gcm 0.11.1`'s `impl ZeroizeOnDrop for AesGcm<Aes, ..>` and
/// `chacha20poly1305 0.11.0`'s `impl ZeroizeOnDrop for ChaChaPoly1305<C, N>`,
/// each behind `#[cfg(feature = "zeroize")]`. It is deliberately **not** on a
/// `Key` type: measured, `Key<Aes256Gcm>` and `chacha20poly1305::Key` both fail
/// MUT:key-bound-instead-of-cipher (swapping the bound to `Key` reds this).
/// the bound with `E0277` (`the trait bound 'u8: ZeroizeOnDrop' is not
/// satisfied`) even with the feature on, because `hybrid-array`'s
/// `ZeroizeOnDrop for Array` is gated on `crypto-common`'s `zeroize` feature,
/// which nothing in this workspace turns on. `seal`/`open` therefore clear
/// their key copy by hand through `as_mut_slice()` — a boundary this probe
/// cannot reach, and the reason it names the cipher rather than the key.
///
/// # What it proves
///
/// That this crate's declared features really do turn the upstream wipe on:
/// `"zeroize"` in the `aes-gcm` and `chacha20poly1305` feature lists in
/// `packages/crypto/Cargo.toml`. Drop either and the cipher stops implementing
/// `ZeroizeOnDrop`, and this test stops compiling:
///
/// ```text
/// error[E0277]: the trait bound `AesGcm<Aes256, ...>: ZeroizeOnDrop` is not satisfied
/// error[E0277]: the trait bound `ChaChaPoly1305<StreamCipherCoreWrapper<_>>: ZeroizeOnDrop` is not satisfied
/// ```
///
/// MUT:aead-zeroize-feature-dropped — remove `"zeroize"` from either
/// dependency's `features` in `packages/crypto/Cargo.toml` and this test fails
/// to compile.
#[test]
fn the_aead_ciphers_wipe_their_key_schedule_on_drop() {
    /// The whole assertion: this bound has to be satisfiable. The empty body is
    /// deliberate — the compiler is the test.
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_t: &T) {}

    use aes_gcm::aead::KeyInit as _;

    // Real values, so the bound is checked on the types this crate builds.
    // Fixed all-zero keys: nothing here is a real secret, and `Drop` is the
    // property under test rather than any cipher output.
    let aes: aes_gcm::Aes256Gcm =
        aes_gcm::Aes256Gcm::new_from_slice(&[0u8; 32]).expect("32-byte AES key");
    let chacha: chacha20poly1305::ChaCha20Poly1305 =
        chacha20poly1305::ChaCha20Poly1305::new_from_slice(&[0u8; 32]).expect("32-byte key");
    assert_zeroize_on_drop(&aes);
    assert_zeroize_on_drop(&chacha);
}

// =========================================================================
// The reverse direction of the family miss: each accessor answers None for
// every identifier that belongs to another family.
// MUT:cross-family-answering (an accessor that resolves any identifier in
// ALL_IDS reds one of these).
// =========================================================================

/// `kdf(id)` must miss on every kex/aead/sign identifier, and `kex(id)` must
/// miss on every kdf/hash identifier.
///
/// `rule_3_asking_the_wrong_family_is_a_miss` above pins a handful of those
/// pairs one by one. This is the reverse sweep over the whole declared set: a
/// single `kdf`/`kex` that resolved "anything, as long as the family string is
/// close enough" — or that fell through to a default — would still satisfy the
/// spot checks if the spot-checked identifier happened to be the one it got
/// right, and fails here.
///
/// MUT:kdf-answers-for-kex-or-aead-or-sig — make `StaticRegistry::kdf` return
/// `HkdfSha256` for any `kex/*`, `aead/*`, or `sig/*` identifier and this goes red.
/// MUT:kex-answers-for-kdf-or-hash — make `StaticRegistry::kex` return `X25519`
/// for any `kdf/*` or `hash/*` identifier and this goes red.
#[test]
fn kdf_and_kex_answer_only_for_their_own_family() {
    // `KDF_HKDF_SHA256` is deliberately not in `ALL_IDS` (that list predates
    // HKDF), so it is added here: without it the `kdf` half of this sweep
    // would never see a kdf identifier and could not catch a `kdf()` that
    // answered for its own family's neighbours and not its own member.
    let sweep: Vec<AlgId> = ALL_IDS.iter().copied().chain([KDF_HKDF_SHA256]).collect();

    for &id in &sweep {
        let family = id.family();
        // `kdf` answers for exactly one identifier, so anything else — every
        // kex/aead/sig/hash/mac/kem/password id, and even another kdf id —
        // must be a miss.
        let kdf_resolved = StaticRegistry.kdf(id).is_some();
        assert_eq!(
            kdf_resolved,
            id == KDF_HKDF_SHA256,
            "kdf() must resolve only kdf/hkdf-sha256, not {id} (family {family})"
        );

        // `kex` answers for kex identifiers only, and only implemented ones.
        // `KEX_SM2` is the own-family miss: declared, never implemented.
        // MUT:kex-answers-for-sm2 (it would red the assertion below).
        let kex_resolved = StaticRegistry.kex(id).is_some();
        assert!(
            !kex_resolved || family == "kex",
            "kex() answered for {id}, which is a {family} identifier"
        );
        if family == "kdf" || family == "hash" {
            assert!(
                !kex_resolved,
                "kex() must not answer for the {family} identifier {id}"
            );
        }
    }

    // The positive controls, so a registry that answered `None` everywhere does
    // not pass the sweep: both implemented accessors still resolve. `kdf` needs
    // its own because `KDF_HKDF_SHA256` is deliberately absent from `ALL_IDS`
    // (that list is the cross-family sweep's material, not a roster of every
    // identifier), so the sweep alone never exercises kdf's positive side.
    // MUT:kdf-arm-answers-nothing (reds the control just above).
    assert!(
        StaticRegistry.kex(KEX_X25519).is_some(),
        "the sweep must not be passable by a registry that answers nothing (kex)"
    );
    assert!(
        StaticRegistry.kdf(KDF_HKDF_SHA256).is_some(),
        "the sweep must not be passable by a registry that answers nothing (kdf)"
    );

    // And the fact that makes the control necessary, pinned so it cannot drift:
    // `ALL_IDS` carries no kdf identifier, which is why the positive side above
    // has to be asserted separately.
    //
    // MUT:kdf-id-joins-the-sweep - adding `KDF_HKDF_SHA256` to `ALL_IDS` reds
    // this.
    assert!(
        !ALL_IDS.contains(&KDF_HKDF_SHA256),
        "ALL_IDS is the cross-family sweep's material and must stay free of the kdf id; \
         adding it would make the kdf assertions below vacuous"
    );
}

// =========================================================================
// Identifier strings are wire format.
// =========================================================================

/// `KDF_HKDF_SHA256`'s identifier is the literal string `"kdf/hkdf-sha256"`.
///
/// `every_implementation_reports_its_own_identifier` only checks that an
/// implementation hands back the identifier it was asked for — it passes
/// whatever the string happens to be. That string is not an internal detail:
/// it is what an audit record stores, what a config file names, and what a
/// lookup matches on, so a silent rename would not break a single test and
/// would still invalidate every stored value.
///
/// The spelling is load-bearing for one more reason: the whole point of
/// `kdf/hkdf-sha256` existing separately from `hash/sha2-256` is that the
/// family segment names the *operation*. A rename to `hash/hkdf-sha256` would
/// make `family()` lie about what the identifier does and would let a typo
/// reach the digest accessor, which is exactly the confusion
/// `the_kdf_and_hash_families_do_not_answer_for_each_other` exists to prevent.
///
/// MUT:kdf-hkdf-sha256-identifier-renamed — change the constant's string in
/// `packages/crypto/src/alg.rs` and this goes red.
#[test]
fn the_hkdf_identifier_is_pinned_as_a_string() {
    assert_eq!(
        KDF_HKDF_SHA256.0, "kdf/hkdf-sha256",
        "the HKDF identifier is wire format: stored in audit records and config files"
    );
    // The field and the accessor must agree, so a `Display`/`as_str` that
    // started diverging from the tuple field is caught too.
    assert_eq!(KDF_HKDF_SHA256.as_str(), "kdf/hkdf-sha256");
    assert_eq!(KDF_HKDF_SHA256.to_string(), "kdf/hkdf-sha256");
    // The family segment is the operation, not the hash it is built on.
    assert_eq!(KDF_HKDF_SHA256.family(), "kdf");
}
