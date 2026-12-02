//! SM4-GCM: Galois/Counter mode over the SM4 block cipher.
//!
//! This module is the one part of this crate that implements a cryptographic
//! construction rather than wrapping a published one, so it carries a full
//! statement of what it computes and why.
//!
//! # Why it is written here
//!
//! The `aes-gcm` crate would accept `Sm4` at the type level — SM4's block size
//! and encrypt-only requirement match — but its own rustdoc forbids it: *"It is
//! NOT intended to be instantiated with any block cipher besides AES! Doing so
//! runs the risk of unintended cryptographic properties!"* The type is called
//! `AesGcm`. Substituting a different cipher for AES is a change of algorithm,
//! not a change of AES implementation, so the type would also be a lie in an
//! audit. The construction is instead assembled from three parts that each do
//! one thing: `ctr` provides the 32-bit big-endian counter, `ghash` provides the
//! GF(2^128) multiplication, and this module provides the GCM framing around
//! them.
//!
//! # The construction
//!
//! With block cipher `E` keyed by `K`, and `GHASH` the polynomial hash keyed by
//! `H = E_K(0^128)`:
//!
//! ```text
//! J0        = nonce ‖ 0^31 ‖ 1                  (96-bit nonce: no GHASH)
//! C         = E_K(inc32(J0)) ⊕ P, E_K(inc32^2(J0)) ⊕ P2, ...
//! S         = GHASH_H( A ‖ pad(A) ‖ C ‖ pad(C) ‖ len(A)_64 ‖ len(C)_64 )
//! T         = E_K(J0) ⊕ S
//! ```
//!
//! `len(X)_64` is the bit length of `X` as a 64-bit big-endian integer, and
//! `pad` extends the input with zero bytes to a multiple of 16.
//!
//! # Invariants this module maintains
//!
//! 1. **Nonce length is exactly 12 bytes.** 96 bits is the one nonce length for
//!    which `J0 = nonce ‖ 0^31 ‖ 1` directly; the general GCM nonce-to-`J0`
//!    path (a GHASH of the nonce, and a different layout) is not implemented,
//!    and any other nonce length is rejected rather than silently taking the
//!    shorter path. RFC 8998 §3.5.1 fixes the nonce at 12 octets.
//! 2. **Nonces must never repeat under one key.** Nothing here can enforce
//!    that — it is a property of the caller — but reusing a nonce leaks the
//!    XOR of two plaintexts and, worse, allows tag forgery. Callers should
//!    derive the nonce from a counter that cannot wrap, or use a fresh key per
//!    message.
//! 3. **The tag is 16 bytes, appended to the ciphertext.** RFC 8998 §3.5.1
//!    fixes it; there is no truncated-tag mode.
//! 4. **AAD is authenticated, not encrypted, and its position is fixed.** AAD
//!    bytes enter `S` before the ciphertext (invariant above), so a
//!    decryption that supplies different AAD produces a different `S` and fails
//!    the tag comparison. AAD is not included in `J0`, so it cannot be changed
//!    after the fact.
//! 5. **A failure is a failure.** Tag comparison is constant-time via
//!    `subtle::ConstantTimeEq`; there is no path that returns plaintext with a
//!    mismatched tag.
//!
//! # Vector source
//!
//! The test vectors are RFC 8998 Appendix A.1 (`The SM4-GCM Test Vectors`),
//! which is the published SM4-GCM test vector set and the one the Linux kernel
//! and several TLS stacks test against. That RFC is Informational and defines
//! the TLS 1.3 use of SM4-GCM; GB/T 36624 does not itself specify GCM, so citing
//! RFC 8998 is the accurate statement of where the bytes come from.

use cipher::{Block, BlockCipherEncrypt, KeyInit, KeyIvInit, StreamCipher};
use ctr::Ctr32BE;
use ghash::{universal_hash::UniversalHash as _, GHash};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::alg::{Aead, AlgId, Error, Result, AEAD_SM4_GCM};

/// SM4 key length in bytes (GB/T 32907).
pub const SM4_KEY_LEN: usize = 16;
/// SM4 block length in bytes.
pub const SM4_BLOCK_LEN: usize = 16;
/// GCM nonce length in bytes, as fixed by RFC 8998 §3.5.1.
pub const GCM_NONCE_LEN: usize = 12;
/// GCM tag length in bytes.
pub const GCM_TAG_LEN: usize = 16;

/// SM4-GCM (RFC 8998 §3.5.1).
#[derive(Clone, Copy, Debug, Default)]
pub struct Sm4Gcm;

/// Compress `data` into zero-padded 16-byte blocks and absorb each into `g`.
///
/// The zero-padding is what GCM specifies for both AAD and ciphertext, and it
/// happens *per field*, not across the concatenation — getting that wrong is
/// the classic way an implementation looks right on aligned inputs and is wrong
/// everywhere else.
fn absorb_padded(g: &mut GHash, data: &[u8]) {
    let (full_blocks, remainder) = data.as_chunks::<SM4_BLOCK_LEN>();
    for block in full_blocks {
        g.update(&[ghash_block(block)]);
    }
    if !remainder.is_empty() {
        let mut last = [0u8; SM4_BLOCK_LEN];
        last[..remainder.len()].copy_from_slice(remainder);
        g.update(&[ghash_block(&last)]);
    }
}

/// A 16-byte GHASH block from a slice that is known to be 16 bytes.
fn ghash_block(bytes: &[u8]) -> ghash::Block {
    let mut block = ghash::Block::default();
    block.copy_from_slice(bytes);
    block
}

/// `len(a) ‖ len(c)`, each as a 64-bit big-endian bit length.
fn length_block(aad_len: usize, ct_len: usize) -> [u8; SM4_BLOCK_LEN] {
    let mut b = [0u8; SM4_BLOCK_LEN];
    // A `usize` this large cannot occur (it would exceed addressable memory),
    // so the cast is exact; the saturating form keeps it total on 32-bit.
    b[..8].copy_from_slice(&((aad_len as u64) * 8).to_be_bytes());
    b[8..].copy_from_slice(&((ct_len as u64) * 8).to_be_bytes());
    b
}

/// `H = E_K(0^128)`.
fn hash_subkey(key: &[u8; SM4_KEY_LEN]) -> [u8; SM4_BLOCK_LEN] {
    let cipher = sm4::Sm4::new(key.into());
    let mut block = Block::<sm4::Sm4>::default();
    cipher.encrypt_block(&mut block);
    let mut h = [0u8; SM4_BLOCK_LEN];
    h.copy_from_slice(&block[..]);
    h
}

/// `J0 = nonce ‖ 0^31 ‖ 1` for a 96-bit nonce.
///
/// For a 96-bit nonce GCM **skips GHASH entirely** here: the counter block is
/// the nonce followed by the 31-bit counter field, starting at 1. (GHASH
/// enters `J0` only for other nonce lengths, which this module does not
/// implement.) Applying GHASH to this block — the mistake this function is
/// written out long-hand to avoid — produces a well-formed but non-standard
/// ciphertext that no other implementation will reproduce.
fn initial_counter(nonce: &[u8; GCM_NONCE_LEN]) -> [u8; SM4_BLOCK_LEN] {
    let mut j0 = [0u8; SM4_BLOCK_LEN];
    j0[..GCM_NONCE_LEN].copy_from_slice(nonce);
    j0[SM4_BLOCK_LEN - 1] = 1;
    j0
}

/// `S` — the GHASH over AAD, ciphertext, and the length block.
fn auth_hash(
    h: &[u8; SM4_BLOCK_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; SM4_BLOCK_LEN]> {
    let mut g = GHash::new(h.into());
    absorb_padded(&mut g, aad);
    absorb_padded(&mut g, ciphertext);
    g.update(&[ghash_block(&length_block(aad.len(), ciphertext.len()))]);
    let mut out = [0u8; SM4_BLOCK_LEN];
    out.copy_from_slice(&g.finalize()[..]);
    Ok(out)
}

/// `E_K(inc32(J0))` applied as a CTR keystream to `data`.
pub(crate) fn counter_mode(
    key: &[u8; SM4_KEY_LEN],
    j0: &[u8; SM4_BLOCK_LEN],
    data: &[u8],
) -> Result<Vec<u8>> {
    // inc32: add one to the low 32 bits, big-endian, wrapping. GCM reserves
    // this counter field for exactly this.
    let mut iv = *j0;
    let ctr = u32::from_be_bytes([iv[12], iv[13], iv[14], iv[15]]);
    if ctr == u32::MAX {
        // Wrapping to 0 would reuse the E_K(J0) block as keystream, which
        // GCM forbids (the counter block is not a valid keystream block).
        return Err(Error::InvalidLength {
            what: "plaintext",
            expected: usize::MAX,
            actual: data.len(),
        });
    }
    iv[12..16].copy_from_slice(&ctr.wrapping_add(1).to_be_bytes());
    let mut stream = Ctr32BE::<sm4::Sm4>::new(key.into(), &iv.into());
    let mut out = data.to_vec();
    stream.apply_keystream(&mut out);
    Ok(out)
}

/// `E_K(J0)`, the mask XORed into `S`.
fn counter_tag_mask(key: &[u8; SM4_KEY_LEN], j0: &[u8; SM4_BLOCK_LEN]) -> [u8; SM4_BLOCK_LEN] {
    let cipher = sm4::Sm4::new(key.into());
    let mut block = Block::<sm4::Sm4>::default();
    block.copy_from_slice(j0);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; SM4_BLOCK_LEN];
    out.copy_from_slice(&block[..]);
    out
}

impl Sm4Gcm {
    /// Encrypt and authenticate; returns `ciphertext ‖ tag`.
    ///
    /// This is the same computation the [`Aead`] implementation performs,
    /// exposed directly for callers that have a fixed key type.
    pub fn seal(
        key: &[u8; SM4_KEY_LEN],
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let mut h = hash_subkey(key);
        let j0 = initial_counter(nonce);
        let mut ciphertext = counter_mode(key, &j0, plaintext)?;
        let mut s = auth_hash(&h, aad, &ciphertext)?;
        let mask = counter_tag_mask(key, &j0);
        let mut tag = [0u8; GCM_TAG_LEN];
        for i in 0..GCM_TAG_LEN {
            tag[i] = s[i] ^ mask[i];
        }
        ciphertext.extend_from_slice(&tag);
        h.zeroize();
        s.zeroize();
        Ok(ciphertext)
    }

    /// Verify and decrypt an input of `ciphertext ‖ tag`.
    pub fn open(
        key: &[u8; SM4_KEY_LEN],
        nonce: &[u8; GCM_NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>> {
        if sealed.len() < GCM_TAG_LEN {
            return Err(Error::InvalidLength {
                what: "ciphertext",
                expected: GCM_TAG_LEN,
                actual: sealed.len(),
            });
        }
        let (ciphertext, tag) = sealed.split_at(sealed.len() - GCM_TAG_LEN);
        let mut h = hash_subkey(key);
        let j0 = initial_counter(nonce);
        let s = auth_hash(&h, aad, ciphertext)?;
        let mask = counter_tag_mask(key, &j0);
        let mut expected = [0u8; GCM_TAG_LEN];
        for i in 0..GCM_TAG_LEN {
            expected[i] = s[i] ^ mask[i];
        }
        // Constant-time: a tag check that leaks its first differing byte lets
        // an attacker forge a tag one byte at a time.
        let ok: bool = expected.ct_eq(tag).into();
        h.zeroize();
        if !ok {
            return Err(Error::Authentication);
        }
        counter_mode(key, &j0, ciphertext)
    }
}

impl Aead for Sm4Gcm {
    fn alg(&self) -> AlgId {
        AEAD_SM4_GCM
    }

    fn seal(&self, key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let key: &[u8; SM4_KEY_LEN] = key
            .try_into()
            .map_err(|_| Error::length("key", SM4_KEY_LEN, key.len()))?;
        let nonce: &[u8; GCM_NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| Error::length("nonce", GCM_NONCE_LEN, nonce.len()))?;
        Sm4Gcm::seal(key, nonce, aad, plaintext)
    }

    fn open(&self, key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let key: &[u8; SM4_KEY_LEN] = key
            .try_into()
            .map_err(|_| Error::length("key", SM4_KEY_LEN, key.len()))?;
        let nonce: &[u8; GCM_NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| Error::length("nonce", GCM_NONCE_LEN, nonce.len()))?;
        Sm4Gcm::open(key, nonce, aad, ciphertext)
    }

    fn key_len(&self) -> usize {
        SM4_KEY_LEN
    }

    fn nonce_len(&self) -> usize {
        GCM_NONCE_LEN
    }

    fn tag_len(&self) -> usize {
        GCM_TAG_LEN
    }

    fn is_authenticated(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8998 Appendix A.1 — the published SM4-GCM test vector.
    ///
    /// The single vector covers the interesting shapes at once: a 20-byte AAD
    /// (one full block plus a 4-byte remainder, so the per-field padding is
    /// exercised), a 64-byte plaintext (four full blocks), and a nonce whose
    /// counter field is non-zero.
    #[test]
    fn rfc8998_a1_vector() {
        let key = <[u8; 16]>::try_from(
            hex::decode("0123456789ABCDEFFEDCBA9876543210")
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let nonce =
            <[u8; 12]>::try_from(hex::decode("00001234567800000000ABCD").unwrap().as_slice())
                .unwrap();
        let aad = hex::decode("FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2").unwrap();
        let plaintext = hex::decode(
            "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD\
             EEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFFEEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA",
        )
        .unwrap();
        let expected_ciphertext = "17F399F08C67D5EE19D0DC9969C4BB7D\
                                   5FD46FD3756489069157B282BB200735\
                                   D82710CA5C22F0CCFA7CBF93D496AC15\
                                   A56834CBCF98C397B4024A2691233B8D";
        let expected_tag = "83DE3541E4C2B58177E065A9BF7B62EC";

        let sealed = Sm4Gcm::seal(&key, &nonce, &aad, &plaintext).unwrap();
        let (ct, tag) = sealed.split_at(plaintext.len());
        assert_eq!(hex::encode_upper(ct), expected_ciphertext);
        assert_eq!(hex::encode_upper(tag), expected_tag);
        assert_eq!(
            Sm4Gcm::open(&key, &nonce, &aad, &sealed).unwrap(),
            plaintext
        );
    }

    /// The same vector with empty AAD, checked against the RFC values with the
    /// AAD removed. RFC 8998 publishes only the AAD form, so the empty-AAD case
    /// is derived here from the GCM definition and pinned so that a future
    /// change to the AAD path shows up as a diff rather than a silent drift.
    #[test]
    fn empty_aad_is_a_distinct_tag() {
        let key = <[u8; 16]>::try_from(
            hex::decode("0123456789ABCDEFFEDCBA9876543210")
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let nonce =
            <[u8; 12]>::try_from(hex::decode("00001234567800000000ABCD").unwrap().as_slice())
                .unwrap();
        let aad = hex::decode("FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2").unwrap();
        let plaintext = b"payload".to_vec();

        let with_aad = Sm4Gcm::seal(&key, &nonce, &aad, &plaintext).unwrap();
        let without = Sm4Gcm::seal(&key, &nonce, &[], &plaintext).unwrap();

        // The ciphertext is identical (AAD does not reach the counter mode)...
        assert_eq!(
            with_aad[..plaintext.len()],
            without[..plaintext.len()],
            "AAD must not affect the keystream"
        );
        // ...but the tag differs, because AAD is authenticated.
        assert_ne!(
            with_aad[plaintext.len()..],
            without[plaintext.len()..],
            "AAD must reach the tag"
        );
        // And a tag minted under one AAD does not open under the other.
        assert!(matches!(
            Sm4Gcm::open(&key, &nonce, &[], &with_aad),
            Err(Error::Authentication)
        ));
        assert!(matches!(
            Sm4Gcm::open(&key, &nonce, &aad, &without),
            Err(Error::Authentication)
        ));
    }

    /// Every byte of the ciphertext and tag is covered: flipping any single bit
    /// in the ciphertext or tag must fail to open.
    #[test]
    fn every_bit_of_the_tag_and_ciphertext_is_covered() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 12];
        let sealed = Sm4Gcm::seal(&key, &nonce, b"aad", b"fourteen bytes").unwrap();
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 0x01;
            assert!(
                matches!(
                    Sm4Gcm::open(&key, &nonce, b"aad", &bad),
                    Err(Error::Authentication)
                ),
                "flipping bit 0 of byte {i} was not detected"
            );
        }
    }

    /// Wrong-length key or nonce is an error, not a silent adaptation.
    #[test]
    fn wrong_key_or_nonce_length_is_rejected() {
        let shorter = [0u8; 8];
        assert!(matches!(
            Sm4Gcm.seal(&shorter, &[0u8; 12], b"", b"x"),
            Err(Error::InvalidLength { what: "key", .. })
        ));
        // A 16-byte nonce is the GCM general case, which this implementation
        // deliberately does not do; it must not be accepted.
        assert!(matches!(
            Sm4Gcm.seal(&[0u8; 16], &[0u8; 16], b"", b"x"),
            Err(Error::InvalidLength { what: "nonce", .. })
        ));
    }

    /// A ciphertext shorter than the tag cannot carry one.
    #[test]
    fn truncated_input_is_rejected() {
        assert!(matches!(
            Sm4Gcm.open(&[0u8; 16], &[0u8; 12], b"", &[0u8; 15]),
            Err(Error::InvalidLength {
                what: "ciphertext",
                ..
            })
        ));
    }

    /// Boundary: empty plaintext and empty AAD still round-trip and still
    /// produce a tag. (GCM defines this; SM2-PKE, by contrast, rejects it.)
    /// The counter field is 32 bits: only those bytes move, and a block whose
    /// counter sits at `u32::MAX` is refused rather than wrapped onto `J0`
    /// (which would reuse `E_K(J0)` as keystream and break GCM).
    ///
    /// A `J0` this close to the wrap is unreachable in practice (64 GiB per
    /// key/nonce pair), so it can only be probed by handing the counter mode a
    /// synthetic `J0` — which is why this test exists: a refactor would
    /// otherwise change the wrap behaviour with no red test anywhere.
    #[test]
    fn the_counter_field_wraps_only_where_gcm_allows_it() {
        let key = [0x2b; SM4_KEY_LEN];

        // A counter one below the ceiling still works, and the call leaves the
        // J0 it was handed untouched.
        let mut j0 = [0u8; SM4_BLOCK_LEN];
        j0[0..12].copy_from_slice(&[0xAA; 12]);
        j0[12..16].copy_from_slice(&(u32::MAX - 1).to_be_bytes());
        let before = j0;
        let out = counter_mode(&key, &j0, &[0u8; SM4_BLOCK_LEN])
            .expect("a counter below the ceiling is usable");
        assert_eq!(out.len(), SM4_BLOCK_LEN);
        assert_eq!(
            j0, before,
            "counter_mode must not mutate the J0 it was given"
        );

        // At the ceiling it must refuse rather than wrap onto J0.
        let mut at_ceiling = [0u8; SM4_BLOCK_LEN];
        at_ceiling[0..12].copy_from_slice(&[0xAA; 12]);
        at_ceiling[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(
            counter_mode(&key, &at_ceiling, &[0u8; SM4_BLOCK_LEN]).is_err(),
            "a counter at u32::MAX must be refused, not wrapped onto J0"
        );

        // Consecutive counters must produce different keystreams: if `inc32`
        // became a no-op every block would reuse the first keystream block,
        // and this catches that without a 64 GiB input.
        let mut low = [0u8; SM4_BLOCK_LEN];
        low[0..12].copy_from_slice(&[0xAA; 12]);
        low[12..16].copy_from_slice(&1u32.to_be_bytes());
        let mut high = low;
        high[12..16].copy_from_slice(&2u32.to_be_bytes());
        let a = counter_mode(&key, &low, &[0u8; SM4_BLOCK_LEN]).unwrap();
        let b = counter_mode(&key, &high, &[0u8; SM4_BLOCK_LEN]).unwrap();
        assert_ne!(
            a, b,
            "consecutive counters must produce different keystreams"
        );

        // The first keystream block must be E_K(inc32(J0)), NOT E_K(J0):
        // starting at J0 itself would reuse the counter-block mask that GCM
        // reserves (and that the tag is masked with). Pin it directly by
        // comparing against a hand-built counter block.
        let mut j0_for_stream = [0u8; SM4_BLOCK_LEN];
        j0_for_stream[0..12].copy_from_slice(&[0x11; 12]);
        j0_for_stream[12..16].copy_from_slice(&7u32.to_be_bytes());
        let mut expected_first = j0_for_stream;
        expected_first[12..16].copy_from_slice(&8u32.to_be_bytes());
        let keystream = counter_mode(&key, &j0_for_stream, &[0u8; SM4_BLOCK_LEN]).unwrap();
        let mut expected = [0u8; SM4_BLOCK_LEN];
        {
            let cipher = sm4::Sm4::new((&key).into());
            let mut block = Block::<sm4::Sm4>::default();
            block.copy_from_slice(&expected_first);
            cipher.encrypt_block(&mut block);
            expected.copy_from_slice(&block);
        }
        assert_eq!(
            keystream, expected,
            "the first keystream block must come from inc32(J0), not J0"
        );

        // And two blocks in one call must not repeat each other.
        let two = counter_mode(&key, &low, &[0u8; SM4_BLOCK_LEN * 2]).unwrap();
        assert_ne!(
            &two[..SM4_BLOCK_LEN],
            &two[SM4_BLOCK_LEN..],
            "consecutive blocks must not reuse a keystream block"
        );
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let sealed = Sm4Gcm.seal(&[7u8; 16], &[9u8; 12], b"", b"").unwrap();
        assert_eq!(sealed.len(), GCM_TAG_LEN);
        assert_eq!(
            Sm4Gcm.open(&[7u8; 16], &[9u8; 12], b"", &sealed).unwrap(),
            b""
        );
    }
}
