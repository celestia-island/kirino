//! SM4 mode vectors and SM2 cross-checks that need an independent reference.
//!
//! The SM4-GCM vector lives next to the construction (in `sm/gcm.rs`) because a
//! reviewer of that file should not have to leave it to find the bytes it is
//! checked against. This file covers the other two modes.

#![cfg(feature = "sm")]

use kirino_crypto::{
    Aead, AeadStrength, AlgId, Registry, StaticRegistry, AEAD_SM4_CBC_ETM, AEAD_SM4_CTR,
    AEAD_SM4_GCM,
};

/// Resolve an AEAD implementation through the registry, as a caller would.
fn aead(id: AlgId) -> &'static dyn Aead {
    StaticRegistry.aead(id).expect("compiled in")
}

fn key_0123() -> Vec<u8> {
    hex::decode("0123456789abcdeffedcba9876543210").unwrap()
}

/// SM4-ECB known answer from GB/T 32907-2016 Appendix A.1 — the base vector the
/// mode comparisons below inherit their key from, checked through the cipher
/// this crate actually uses.
///
/// `E_k(0123456789abcdef fedcba9876543210) = 681edf34d206965e86b3e94f536e4246`.
#[test]
fn sm4_block_gbt32907_a1() {
    use cipher::{Block, BlockCipherEncrypt, KeyInit};
    let cipher = sm4::Sm4::new(key_0123().as_slice().try_into().unwrap());
    let mut block = Block::<sm4::Sm4>::default();
    block.copy_from_slice(&hex::decode("0123456789abcdeffedcba9876543210").unwrap());
    cipher.encrypt_block(&mut block);
    assert_eq!(hex::encode(&block[..]), "681edf34d206965e86b3e94f536e4246");
}

/// SM4-CTR against OpenSSL's `sm4-ctr`, an independent implementation.
///
/// Produced with (OpenSSL 3.x):
/// ```text
/// printf '\x00\x01...\x0f' | openssl enc -sm4-ctr \
///     -K 0123456789abcdeffedcba9876543210 \
///     -iv 0123456789abcdeffedcba9876543210 -nopad
/// ```
/// → `681fdd37d60390598ebae3445f634c49`.
///
/// Note the CTR keystream here starts from counter block *`IV`* (as OpenSSL and
/// `ctr` both define the mode), not from `IV + 1` as GCM does — which is the
/// difference between `aead/sm4-ctr` and `aead/sm4-gcm`, and why the two are
/// separate identifiers rather than one "SM4-CTR-GCM".
#[test]
fn sm4_ctr_matches_openssl() {
    let aead = aead(AEAD_SM4_CTR);
    let key = key_0123();
    let iv = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
    let pt = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let ct = aead.seal(&key, &iv, b"", &pt).unwrap();
    assert_eq!(hex::encode(&ct), "681fdd37d60390598ebae3445f634c49");
    assert_eq!(aead.open(&key, &iv, b"", &ct).unwrap(), pt);
    // CTR is its own inverse, so a "decrypt" of the plaintext yields the
    // ciphertext: this pins that `open` is not accidentally doing something
    // else that happens to round-trip.
    assert_eq!(aead.open(&key, &iv, b"", &pt).unwrap(), ct);
}

/// SM4-CTR is in the `aead/*` family by identifier but is **not**
/// authenticated, and says so. This is the negative control for anyone who
/// trusts the family prefix.
#[test]
fn sm4_ctr_is_not_authenticated_and_tampering_is_undetected() {
    let aead = aead(AEAD_SM4_CTR);
    assert!(!aead.is_authenticated());
    assert_eq!(aead.tag_len(), 0);
    assert_eq!(aead.strength(), AeadStrength::ConfidentialityOnly);

    let key = [3u8; 16];
    let iv = [4u8; 16];
    let sealed = aead.seal(&key, &iv, b"ignored aad", b"secret").unwrap();
    let mut tampered = sealed.clone();
    tampered[0] ^= 0x01;
    // It opens — with corrupted plaintext. That is the point of the warning.
    let out = aead.open(&key, &iv, b"", &tampered).unwrap();
    assert_ne!(out, b"secret");
}

/// The authenticated SM4 modes report `Authenticated`, and their tags actually
/// reject tampering — the contrast with `sm4-ctr` above.
#[test]
fn authenticated_sm4_modes_reject_tampering() {
    for id in [AEAD_SM4_GCM, AEAD_SM4_CBC_ETM] {
        let aead = aead(id);
        assert!(aead.is_authenticated(), "{id}");
        assert_eq!(aead.strength(), AeadStrength::Authenticated);
        let key = vec![9u8; aead.key_len()];
        let nonce = vec![1u8; aead.nonce_len()];
        let sealed = aead.seal(&key, &nonce, b"aad", b"payload").unwrap();
        let last = sealed.len() - 1;
        let mut bad = sealed.clone();
        bad[last] ^= 0x80;
        assert!(aead.open(&key, &nonce, b"aad", &bad).is_err(), "{id}");
    }
}

/// SM4-GCM's nonce is 12 bytes and SM4-CBC-ETM's is 16. A caller that assumes
/// "a nonce is a nonce" gets a length error, not a silently different mode.
#[test]
fn sm4_modes_differ_in_nonce_and_tag_length() {
    let gcm = aead(AEAD_SM4_GCM);
    let cbc = aead(AEAD_SM4_CBC_ETM);
    assert_eq!(
        (gcm.key_len(), gcm.nonce_len(), gcm.tag_len()),
        (16, 12, 16)
    );
    // CBC-ETM carries a full 32-byte HMAC-SM3 tag, not a 16-byte GCM tag.
    assert_eq!(
        (cbc.key_len(), cbc.nonce_len(), cbc.tag_len()),
        (16, 16, 32)
    );
    assert_ne!(gcm.alg(), cbc.alg());
    assert_eq!(gcm.alg(), AlgId("aead/sm4-gcm"));
    assert_eq!(cbc.alg(), AlgId("aead/sm4-cbc-etm"));
}
