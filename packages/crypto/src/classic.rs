//! Classical algorithms — the family's pre-ShangMi set.
//!
//! Everything here is already in the workspace dependency graph before this
//! crate existed, so enabling `classic` (the default) adds no new supply chain.
//!
//! # SHA-1 and HMAC-SHA1 exist for one reason
//!
//! [`Sha1ForTotp`] and [`HmacSha1ForTotp`] are present because RFC 6238's
//! default TOTP parameter set uses HMAC-SHA1 and existing authenticator apps
//! honour nothing else. They are labelled by construction — the type names say
//! `ForTotp`, and their rustdoc says it again — so that reaching for them in a
//! new context is a deliberate act rather than an autocomplete accident. Do not
//! use SHA-1 for signatures, integrity, password hashing, or anything else.
//!
//! # Verify-only ECDSA
//!
//! [`EcdsaP256Verifier`] has no signing counterpart. The family's only use of
//! P-256 is WebAuthn assertion verification, where the private key lives in the
//! authenticator and never reaches the server. Offering a signer here would
//! invite a server-side P-256 key that nothing in the family needs, so the
//! absence is the design.

use zeroize::Zeroize;

use crate::alg::{
    Aead, AlgId, Digest, Error, Kdf, Kex, Mac, PasswordHash, Result, SigEncoding, Signer, Verifier,
    AEAD_AES256_GCM, AEAD_CHACHA20POLY1305, HASH_SHA1, HASH_SHA2_256, KDF_HKDF_SHA256, KEX_X25519,
    MAC_HMAC_SHA1, MAC_HMAC_SHA256, PASSWORD_ARGON2ID, SIG_ECDSA_P256_SHA256, SIG_ED25519,
};

// --- hash -----------------------------------------------------------------

/// SHA-256 (FIPS 180-4).
#[derive(Clone, Copy, Debug, Default)]
pub struct Sha2_256;

impl Digest for Sha2_256 {
    fn alg(&self) -> AlgId {
        HASH_SHA2_256
    }

    fn digest(&self, msg: &[u8]) -> Vec<u8> {
        use sha2::Digest as _;
        sha2::Sha256::digest(msg).to_vec()
    }

    fn digest_len(&self) -> usize {
        32
    }

    fn block_len(&self) -> usize {
        64
    }
}

/// SHA-1 (FIPS 180-4). **TOTP only.**
///
/// Kept because RFC 6238's `HMAC-SHA1` default is what deployed authenticator
/// apps implement. Every other use of SHA-1 is out of scope for this crate.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sha1ForTotp;

impl Digest for Sha1ForTotp {
    fn alg(&self) -> AlgId {
        HASH_SHA1
    }

    fn digest(&self, msg: &[u8]) -> Vec<u8> {
        use sha1::Digest as _;
        sha1::Sha1::digest(msg).to_vec()
    }

    fn digest_len(&self) -> usize {
        20
    }

    fn block_len(&self) -> usize {
        64
    }
}

// --- mac ------------------------------------------------------------------

/// HMAC-SHA256 (RFC 2104).
#[derive(Clone, Copy, Debug, Default)]
pub struct HmacSha256;

impl Mac for HmacSha256 {
    fn alg(&self) -> AlgId {
        MAC_HMAC_SHA256
    }

    fn mac(&self, key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        use hmac::{Hmac, KeyInit, Mac as _};
        let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key)
            .map_err(|_| Error::Malformed("HMAC accepts any key length"))?;
        m.update(msg);
        Ok(m.finalize().into_bytes().to_vec())
    }

    fn verify(&self, key: &[u8], msg: &[u8], tag: &[u8]) -> Result<()> {
        use hmac::{Hmac, KeyInit, Mac as _};
        let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key)
            .map_err(|_| Error::Malformed("HMAC accepts any key length"))?;
        m.update(msg);
        // `verify_slice` is the crate's constant-time comparison.
        m.verify_slice(tag).map_err(|_| Error::Authentication)
    }

    fn mac_len(&self) -> usize {
        32
    }
}

/// HMAC-SHA1 (RFC 2104). **TOTP only** — see [`Sha1ForTotp`].
#[derive(Clone, Copy, Debug, Default)]
pub struct HmacSha1ForTotp;

impl Mac for HmacSha1ForTotp {
    fn alg(&self) -> AlgId {
        MAC_HMAC_SHA1
    }

    fn mac(&self, key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        use hmac::{Hmac, KeyInit, Mac as _};
        let mut m = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(key)
            .map_err(|_| Error::Malformed("HMAC accepts any key length"))?;
        m.update(msg);
        Ok(m.finalize().into_bytes().to_vec())
    }

    fn verify(&self, key: &[u8], msg: &[u8], tag: &[u8]) -> Result<()> {
        use hmac::{Hmac, KeyInit, Mac as _};
        let mut m = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(key)
            .map_err(|_| Error::Malformed("HMAC accepts any key length"))?;
        m.update(msg);
        m.verify_slice(tag).map_err(|_| Error::Authentication)
    }

    fn mac_len(&self) -> usize {
        20
    }
}

// --- aead -----------------------------------------------------------------

/// AES-256-GCM (NIST SP 800-38D), 96-bit nonce, 128-bit tag.
#[derive(Clone, Copy, Debug, Default)]
pub struct Aes256Gcm;

impl Aead for Aes256Gcm {
    fn alg(&self) -> AlgId {
        AEAD_AES256_GCM
    }

    fn seal(&self, key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
        let key: &[u8; 32] = key
            .try_into()
            .map_err(|_| Error::length("key", 32, key.len()))?;
        let nonce: &[u8; 12] = nonce
            .try_into()
            .map_err(|_| Error::length("nonce", 12, nonce.len()))?;
        let cipher = aes_gcm::Aes256Gcm::new(key.into());
        cipher
            .encrypt(
                nonce.into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::Authentication)
    }

    fn open(&self, key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
        let key: &[u8; 32] = key
            .try_into()
            .map_err(|_| Error::length("key", 32, key.len()))?;
        let nonce: &[u8; 12] = nonce
            .try_into()
            .map_err(|_| Error::length("nonce", 12, nonce.len()))?;
        if ciphertext.len() < 16 {
            return Err(Error::length("ciphertext", 16, ciphertext.len()));
        }
        let cipher = aes_gcm::Aes256Gcm::new(key.into());
        cipher
            .decrypt(
                nonce.into(),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| Error::Authentication)
    }

    fn key_len(&self) -> usize {
        32
    }

    fn nonce_len(&self) -> usize {
        12
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn is_authenticated(&self) -> bool {
        true
    }
}

/// ChaCha20-Poly1305 (RFC 8439), 96-bit nonce, 128-bit tag.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChaCha20Poly1305;

impl Aead for ChaCha20Poly1305 {
    fn alg(&self) -> AlgId {
        AEAD_CHACHA20POLY1305
    }

    fn seal(&self, key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
        let key: &[u8; 32] = key
            .try_into()
            .map_err(|_| Error::length("key", 32, key.len()))?;
        let nonce: &[u8; 12] = nonce
            .try_into()
            .map_err(|_| Error::length("nonce", 12, nonce.len()))?;
        let cipher = chacha20poly1305::ChaCha20Poly1305::new(key.into());
        cipher
            .encrypt(
                nonce.into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::Authentication)
    }

    fn open(&self, key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
        let key: &[u8; 32] = key
            .try_into()
            .map_err(|_| Error::length("key", 32, key.len()))?;
        let nonce: &[u8; 12] = nonce
            .try_into()
            .map_err(|_| Error::length("nonce", 12, nonce.len()))?;
        if ciphertext.len() < 16 {
            return Err(Error::length("ciphertext", 16, ciphertext.len()));
        }
        let cipher = chacha20poly1305::ChaCha20Poly1305::new(key.into());
        cipher
            .decrypt(
                nonce.into(),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| Error::Authentication)
    }

    fn key_len(&self) -> usize {
        32
    }

    fn nonce_len(&self) -> usize {
        12
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn is_authenticated(&self) -> bool {
        true
    }
}

// --- signature ------------------------------------------------------------

/// Ed25519 (RFC 8032): sign and verify.
///
/// The key material is not stored. [`sign`](Signer::sign) takes a 64-byte
/// keypair (`secret ‖ public`, ed25519-dalek's `to_keypair_bytes` layout) and
/// [`verify`](Verifier::verify) takes the 32-byte public key. Preferring an
/// explicit key argument over a stored key keeps this type `Copy` and stateless,
/// which is what lets the registry return a shared borrow.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ed25519Signer;

impl Ed25519Signer {
    /// Sign `msg` with `keypair` (`secret(32) ‖ public(32)`).
    ///
    /// This is the signing entry point with the key supplied explicitly; the
    /// [`Signer`] trait implementation signs with the key passed to
    /// [`Registry::signer`] — which it does not receive — so it returns
    /// [`Error::Unsupported`] and callers use this method instead. See the
    /// module note "No ambient key".
    pub fn sign_with(&self, keypair: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        use ed25519_dalek::Signer as _;
        let keypair: &[u8; 64] = keypair
            .try_into()
            .map_err(|_| Error::length("keypair", 64, keypair.len()))?;
        let sk = ed25519_dalek::SigningKey::from_keypair_bytes(keypair)
            .map_err(|_| Error::Malformed("not an Ed25519 keypair"))?;
        Ok(sk.sign(msg).to_bytes().to_vec())
    }

    /// Verify `sig` over `msg` under `public` (32 bytes).
    pub fn verify_with(&self, public: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        let public: &[u8; 32] = public
            .try_into()
            .map_err(|_| Error::length("public key", 32, public.len()))?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(public)
            .map_err(|_| Error::Malformed("not an Ed25519 public key"))?;
        let sig: &[u8; 64] = sig
            .try_into()
            .map_err(|_| Error::length("signature", 64, sig.len()))?;
        let sig = ed25519_dalek::Signature::from_bytes(sig);
        // `verify_strict` rejects small-order and non-canonical points; the
        // permissive variant would accept signatures that a different
        // implementation may reject, which is an interoperability hazard.
        vk.verify_strict(msg, &sig)
            .map_err(|_| Error::Authentication)
    }

    /// The public half of a 64-byte keypair.
    #[must_use]
    pub fn public_of(&self, keypair: &[u8]) -> Option<Vec<u8>> {
        keypair.get(32..64).map(<[u8]>::to_vec)
    }
}

impl Signer for Ed25519Signer {
    fn alg(&self) -> AlgId {
        SIG_ED25519
    }

    /// Ed25519 signing needs the secret key, which this stateless shared
    /// implementation does not carry; use [`Ed25519Signer::sign_with`].
    fn sign(&self, _msg: &[u8]) -> Result<Vec<u8>> {
        Err(Error::Unsupported(
            "Ed25519 signing requires the keypair; call Ed25519Signer::sign_with",
        ))
    }

    fn public_key(&self) -> Vec<u8> {
        Vec::new()
    }

    fn sig_len(&self) -> Option<usize> {
        Some(64)
    }

    fn sig_encoding(&self) -> SigEncoding {
        SigEncoding::Raw
    }
}

impl Verifier for Ed25519Signer {
    fn alg(&self) -> AlgId {
        SIG_ED25519
    }

    fn verify(&self, _msg: &[u8], _sig: &[u8]) -> Result<()> {
        Err(Error::Unsupported(
            "Ed25519 verification requires the public key; call Ed25519Signer::verify_with",
        ))
    }

    fn sig_len(&self) -> Option<usize> {
        Some(64)
    }

    fn sig_encoding(&self) -> SigEncoding {
        SigEncoding::Raw
    }
}

/// ECDSA P-256 / SHA-256 (FIPS 186-5). **Verify only** — see the module note.
///
/// Accepts both encodings: [`SigEncoding::Der`] (what WebAuthn assertions
/// carry) and [`SigEncoding::Raw`] (64-byte `r ‖ s`).
#[derive(Clone, Copy, Debug, Default)]
pub struct EcdsaP256Verifier;

impl Verifier for EcdsaP256Verifier {
    fn alg(&self) -> AlgId {
        SIG_ECDSA_P256_SHA256
    }

    fn verify(&self, _msg: &[u8], _sig: &[u8]) -> Result<()> {
        Err(Error::Unsupported(
            "ECDSA P-256 verification requires the public key; call EcdsaP256Verifier::verify_with",
        ))
    }

    fn sig_len(&self) -> Option<usize> {
        // DER is variable-length; the raw form is always 64.
        None
    }

    fn sig_encoding(&self) -> SigEncoding {
        SigEncoding::Der
    }
}

impl EcdsaP256Verifier {
    /// Verify `sig` over `msg` under `public` (SEC1 uncompressed, 65 bytes).
    ///
    /// `sig` may be DER or raw `r ‖ s`.
    pub fn verify_with(&self, public: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        use p256::ecdsa::signature::Verifier as _;
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(public)
            .map_err(|_| Error::Malformed("not a P-256 SEC1 public key"))?;
        // Try DER first (WebAuthn's encoding), then raw.
        if let Ok(s) = p256::ecdsa::Signature::from_der(sig) {
            return vk.verify(msg, &s).map_err(|_| Error::Authentication);
        }
        let s = p256::ecdsa::Signature::from_slice(sig)
            .map_err(|_| Error::Malformed("signature is neither DER nor 64-byte raw"))?;
        vk.verify(msg, &s).map_err(|_| Error::Authentication)
    }

    /// Verify a raw `r ‖ s` signature over an already-computed SHA-256 digest.
    ///
    /// WebAuthn asserts over `authenticatorData ‖ SHA256(clientDataJSON)`, so
    /// the caller hashes itself and this variant avoids hashing twice.
    pub fn verify_prehash(&self, public: &[u8], digest: &[u8], sig: &[u8]) -> Result<()> {
        use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(public)
            .map_err(|_| Error::Malformed("not a P-256 SEC1 public key"))?;
        let s = p256::ecdsa::Signature::from_slice(sig)
            .or_else(|_| p256::ecdsa::Signature::from_der(sig))
            .map_err(|_| Error::Malformed("unparseable ECDSA signature"))?;
        vk.verify_prehash(digest, &s)
            .map_err(|_| Error::Authentication)
    }
}

// --- key exchange ---------------------------------------------------------

/// X25519 one-step Diffie-Hellman (RFC 7748).
#[derive(Clone, Copy, Debug, Default)]
pub struct X25519;

/// The key pair for a 32-byte scalar: dalek clamps inside `StaticSecret::from`
/// and `PublicKey::from(&secret)`, and both [`Kex::generate`] and
/// [`Kex::generate_with`] go through here so the two cannot clamp differently.
fn keypair_from_scalar(mut bytes: [u8; 32]) -> Result<(Vec<u8>, Vec<u8>)> {
    let secret = x25519_dalek::StaticSecret::from(bytes);
    let public = x25519_dalek::PublicKey::from(&secret);
    bytes.zeroize();
    Ok((secret.to_bytes().to_vec(), public.to_bytes().to_vec()))
}

impl Kex for X25519 {
    fn alg(&self) -> AlgId {
        KEX_X25519
    }

    fn generate(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut bytes = [0u8; 32];
        crate::random::fill(&mut bytes)?;
        let pair = keypair_from_scalar(bytes);
        bytes.zeroize();
        pair
    }

    fn generate_with(&self, rng: &mut dyn crate::alg::Rng) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        let pair = keypair_from_scalar(bytes);
        bytes.zeroize();
        pair
    }

    fn public_key(&self, secret: &[u8]) -> Result<Vec<u8>> {
        let secret: &[u8; 32] = secret
            .try_into()
            .map_err(|_| Error::length("secret key", 32, secret.len()))?;
        let sk = x25519_dalek::StaticSecret::from(*secret);
        Ok(x25519_dalek::PublicKey::from(&sk).to_bytes().to_vec())
    }

    fn agree(&self, secret: &[u8], peer_public: &[u8]) -> Result<Vec<u8>> {
        let secret: &[u8; 32] = secret
            .try_into()
            .map_err(|_| Error::length("secret key", 32, secret.len()))?;
        let peer: &[u8; 32] = peer_public
            .try_into()
            .map_err(|_| Error::length("peer public key", 32, peer_public.len()))?;
        let sk = x25519_dalek::StaticSecret::from(*secret);
        let pk = x25519_dalek::PublicKey::from(*peer);
        let shared = sk.diffie_hellman(&pk);
        // A contributory-behaviour check: an all-zero output means the peer sent
        // a low-order point, and proceeding would hand both sides a "shared"
        // secret the attacker knows.
        if shared.to_bytes() == [0u8; 32] {
            return Err(Error::Malformed(
                "X25519 shared secret is all zero (low-order peer point)",
            ));
        }
        Ok(shared.to_bytes().to_vec())
    }

    fn key_len(&self) -> usize {
        32
    }
}

// --- key derivation -------------------------------------------------------

/// HKDF-SHA256 (RFC 5869).
///
/// The two steps are one method here. [`Kdf::derive`] runs extract (salt, IKM
/// → PRK) and expand (PRK, info → OKM) in one call because that is how every
/// caller in the family uses it — a PRK that escapes the call is a value the
/// caller has to decide what to do with, and the answer is always "nothing".
///
/// `salt = None` maps to HKDF's "no salt" form, which RFC 5869 §2.2 defines as
/// a zero-filled string of HashLen bytes — not as an empty salt, which is a
/// different HMAC key. The distinction is the caller's to state, so it is a
/// parameter rather than a convention.
#[derive(Clone, Copy, Debug, Default)]
pub struct HkdfSha256;

impl HkdfSha256 {
    /// The underlying hash's output length: 32.
    pub const HASH_LEN: usize = 32;
    /// The most this KDF can produce: 255 blocks of `HASH_LEN` (RFC 5869 §2.3).
    pub const MAX_OKM_LEN: usize = 255 * Self::HASH_LEN;
}

impl Kdf for HkdfSha256 {
    fn alg(&self) -> AlgId {
        KDF_HKDF_SHA256
    }

    fn derive(
        &self,
        okm_len: usize,
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
    ) -> Result<Vec<u8>> {
        if okm_len > Self::MAX_OKM_LEN {
            return Err(Error::length("HKDF output", Self::MAX_OKM_LEN, okm_len));
        }
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(salt, ikm);
        let mut okm = vec![0u8; okm_len];
        hk.expand(info, &mut okm)
            .map_err(|_| Error::length("HKDF output", Self::MAX_OKM_LEN, okm_len))?;
        Ok(okm)
    }

    fn max_output_len(&self) -> usize {
        Self::MAX_OKM_LEN
    }
}

// --- password -------------------------------------------------------------

/// Argon2id (RFC 9106) with the family's existing parameters.
///
/// `m = 19456 KiB`, `t = 2`, `p = 1` — the same profile
/// `kirino`'s password path uses, so a hash produced anywhere in the family
/// verifies here and vice versa. The PHC string carries these parameters, so
/// verification reads them from the stored value rather than from this type.
#[derive(Clone, Copy, Debug)]
pub struct Argon2id {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl Default for Argon2id {
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

/// The family's Argon2id profile as a shared implementation.
pub static ARGON2ID: Argon2id = Argon2id {
    memory_kib: 19_456,
    iterations: 2,
    parallelism: 1,
};

impl Argon2id {
    /// The family default parameters.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }

    fn params(&self) -> Result<argon2::Params> {
        argon2::Params::new(self.memory_kib, self.iterations, self.parallelism, None)
            .map_err(|_| Error::PasswordParams("invalid Argon2 parameters"))
    }
}

impl PasswordHash for Argon2id {
    fn alg(&self) -> AlgId {
        PASSWORD_ARGON2ID
    }

    fn hash(&self, password: &[u8]) -> Result<String> {
        use argon2::password_hash::{PasswordHasher as _, SaltString};
        // The salt comes from the OS CSPRNG through this crate's own RNG
        // path, so the argon2 crate's transitive `rand_core` (0.6, alongside
        // the workspace's 0.10) is not on our dependency surface.
        let salt_bytes = crate::random::os_16()?;
        let salt = SaltString::encode_b64(&salt_bytes)
            .map_err(|_| Error::PasswordParams("salt encoding failed"))?;
        let hasher = argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            self.params()?,
        );
        hasher
            .hash_password(password, &salt)
            .map(|h| h.to_string())
            .map_err(|_| Error::PasswordParams("Argon2 hashing failed"))
    }

    fn verify(&self, stored: &str, password: &[u8]) -> Result<()> {
        use argon2::password_hash::PasswordVerifier as _;
        let parsed = argon2::PasswordHash::new(stored)
            .map_err(|_| Error::PasswordParams("not an Argon2 PHC string"))?;
        // Verification uses the parameters embedded in the stored string, not
        // this instance's, so raising the work factor never locks anyone out.
        argon2::Argon2::default()
            .verify_password(password, &parsed)
            .map_err(|_| Error::Authentication)
    }

    fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    fn iterations(&self) -> u32 {
        self.iterations
    }

    fn parallelism(&self) -> u32 {
        self.parallelism
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 180-4 / NIST CAVS SHA-256: the one-block message "abc".
    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            hex::encode(Sha2_256.digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(Sha2_256.digest_len(), 32);
        assert_eq!(Sha2_256.block_len(), 64);
    }

    /// FIPS 180-4: SHA-1 of "abc" (TOTP path, see `Sha1ForTotp`).
    #[test]
    fn sha1_known_vector() {
        assert_eq!(
            hex::encode(Sha1ForTotp.digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(Sha1ForTotp.digest_len(), 20);
    }

    /// RFC 4231 test case 2 for HMAC-SHA256.
    #[test]
    fn hmac_sha256_known_vector() {
        let tag = HmacSha256
            .mac(b"Jefe", b"what do ya want for nothing?")
            .unwrap();
        assert_eq!(
            hex::encode(&tag),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(HmacSha256
            .verify(b"Jefe", b"what do ya want for nothing?", &tag)
            .is_ok());
        assert!(HmacSha256
            .verify(b"Jefe", b"what do ya want for nothing?", &[0u8; 32])
            .is_err());
    }

    /// RFC 2202 test case 2 for HMAC-SHA1 (TOTP path).
    #[test]
    fn hmac_sha1_known_vector() {
        let tag = HmacSha1ForTotp
            .mac(b"Jefe", b"what do ya want for nothing?")
            .unwrap();
        assert_eq!(
            hex::encode(&tag),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    /// NIST GCM test case 2 (AES-256): proceeding from McGrew & Viega's GCM
    /// specification, vector taken from NIST CAVP `gcmEncryptExtIV256`.
    #[test]
    fn aes256_gcm_known_vector() {
        let key = hex::decode("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
            .unwrap();
        let nonce = hex::decode("cafebabefacedbaddecaf888").unwrap();
        let aad = hex::decode("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
        let pt = hex::decode(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        )
        .unwrap();
        let sealed = Aes256Gcm.seal(&key, &nonce, &aad, &pt).unwrap();
        assert_eq!(sealed.len(), pt.len() + 16);
        assert_eq!(
            hex::encode(&sealed[..pt.len()]),
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        );
        assert_eq!(
            hex::encode(&sealed[pt.len()..]),
            "76fc6ece0f4e1768cddf8853bb2d551b"
        );
        assert_eq!(Aes256Gcm.open(&key, &nonce, &aad, &sealed).unwrap(), pt);
    }

    /// RFC 8439 §2.8.2: ChaCha20-Poly1305 AEAD with AAD.
    #[test]
    fn chacha20poly1305_known_vector() {
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let key = hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .unwrap();
        let nonce = hex::decode("070000004041424344454647").unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you \
                   only one tip for the future, sunscreen would be it.";
        let sealed = ChaCha20Poly1305.seal(&key, &nonce, &aad, pt).unwrap();
        assert_eq!(
            hex::encode(&sealed[..pt.len()]),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116"
        );
        assert_eq!(
            hex::encode(&sealed[pt.len()..]),
            "1ae10b594f09e26a7e902ecbd0600691"
        );
    }

    /// RFC 8032 §7.1 test 1 (empty message).
    #[test]
    fn ed25519_known_vector() {
        let secret =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap();
        let public =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap();
        let mut keypair = secret.clone();
        keypair.extend_from_slice(&public);
        let sig = Ed25519Signer.sign_with(&keypair, b"").unwrap();
        assert_eq!(
            hex::encode(&sig),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(Ed25519Signer.verify_with(&public, b"", &sig).is_ok());
        assert!(Ed25519Signer.verify_with(&public, b"x", &sig).is_err());
        assert_eq!(Signer::sig_len(&Ed25519Signer), Some(64));
    }

    /// RFC 6979 A.2.5: ECDSA P-256/SHA-256, verifying the published signature.
    /// ECDSA P-256/SHA-256 against an independently published signature.
    ///
    /// Source: RFC 6979 A.2.5 (P-256, SHA-256, message "sample"). That section
    /// publishes private key
    /// `C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721` and the
    /// deterministic signature
    /// `r = EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716`,
    /// `s = F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8`.
    /// Both encodings are checked, and the negatives show the verifier can fail.
    #[test]
    fn ecdsa_p256_rfc6979_a25() {
        use p256::ecdsa::signature::Verifier as _;

        let r = hex::decode("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716")
            .unwrap();
        let s = hex::decode("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")
            .unwrap();
        let sk_bytes =
            hex::decode("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")
                .unwrap();
        let sk = p256::ecdsa::SigningKey::from_slice(&sk_bytes).unwrap();
        let public = p256::ecdsa::VerifyingKey::to_sec1_bytes(sk.verifying_key());

        let mut raw = r.clone();
        raw.extend_from_slice(&s);
        let sig = p256::ecdsa::Signature::from_slice(&raw).unwrap();
        let der = sig.to_der();

        // The published (r, s) really is the signature this key makes.
        assert!(sk.verifying_key().verify(b"sample", &sig).is_ok());
        // Both encodings verify through the facade.
        assert!(EcdsaP256Verifier
            .verify_with(&public, b"sample", &raw)
            .is_ok());
        assert!(EcdsaP256Verifier
            .verify_with(&public, b"sample", der.as_bytes())
            .is_ok());
        // Negative controls: wrong message, flipped bit, truncated signature.
        assert!(EcdsaP256Verifier
            .verify_with(&public, b"tampered", &raw)
            .is_err());
        let mut bad = raw.clone();
        bad[10] ^= 0x01;
        assert!(EcdsaP256Verifier
            .verify_with(&public, b"sample", &bad)
            .is_err());
        assert!(EcdsaP256Verifier
            .verify_with(&public, b"sample", &raw[..10])
            .is_err());
    }

    /// RFC 7748 §6.1: the X25519 Diffie-Hellman known answer.
    #[test]
    fn x25519_known_vector() {
        let alice_secret =
            hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .unwrap();
        let bob_secret =
            hex::decode("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .unwrap();
        let alice_public = X25519.public_key(&alice_secret).unwrap();
        let bob_public = X25519.public_key(&bob_secret).unwrap();
        assert_eq!(
            hex::encode(&alice_public),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            hex::encode(&bob_public),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        let s1 = X25519.agree(&alice_secret, &bob_public).unwrap();
        let s2 = X25519.agree(&bob_secret, &alice_public).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(
            hex::encode(&s1),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    /// RFC 5869 Appendix A.1 (SHA-256, the full basic vector): IKM `0b`×22,
    /// salt `000102…0c`, info `f0f1…f9`, L = 42. Both the OKM and the
    /// intermediate PRK are pinned, so extract and expand are each checked —
    /// an implementation that got expand right but ignored the salt still
    /// produces *an* OKM, just not this one.
    #[test]
    fn hkdf_sha256_rfc5869_a1() {
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();

        let okm = HkdfSha256
            .derive(42, Some(&salt), &ikm, &info)
            .expect("derive");
        assert_eq!(
            hex::encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a\
             2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        );

        // The PRK is a fact of the construction, not an internal: RFC 5869
        // publishes it, so it is checked through the same crate the facade
        // wraps rather than assumed.
        let (prk, _) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(&salt), &ikm);
        assert_eq!(
            hex::encode(prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        assert_eq!(HkdfSha256.max_output_len(), 255 * 32);
    }

    /// RFC 5869 A.2: a long input, so extract has to compress more than one
    /// block and expand crosses several. A.3 (zero salt) is the `salt = None`
    /// form — the whole point of the `Option` being in the signature.
    #[test]
    fn hkdf_sha256_rfc5869_a2_and_a3() {
        let ikm: Vec<u8> = (0x00..=0x4f).collect();
        let salt: Vec<u8> = (0x60..=0xaf).collect();
        let info: Vec<u8> = (0xb0..=0xff).collect();
        let okm = HkdfSha256
            .derive(82, Some(&salt), &ikm, &info)
            .expect("derive");
        assert_eq!(
            hex::encode(&okm),
            "b11e398dc80327a1c8e7f78c596a4934\
             4f012eda2d4efad8a050cc4c19afa97c\
             59045a99cac7827271cb41c65e590e09\
             da3275600c2f09b8367793a9aca3db71\
             cc30c58179ec3e87c14c01d5c1f3434f\
             1d87"
        );

        // A.3: salt = none, info = none, L = 42 — over the SHORT IKM of A.1,
        // not A.2's. (RFC 5869 §A.3: IKM is 0b×22.) Using A.2's IKM here
        // yields a different, equally valid derivation — which is why the
        // vector is checked rather than reasoned about.
        let okm = HkdfSha256
            .derive(42, None, &[0x0bu8; 22], b"")
            .expect("derive");
        assert_eq!(
            hex::encode(&okm),
            "8da4e775a563c18f715f802a063c5a31\
             b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8"
        );
    }

    /// The length ceiling is enforced, not silently truncated or padded: an
    /// over-long request must be an error a caller has to handle.
    #[test]
    fn hkdf_output_length_is_checked() {
        assert!(matches!(
            HkdfSha256.derive(255 * 32 + 1, None, b"ikm", b"info"),
            Err(Error::InvalidLength {
                what: "HKDF output",
                expected: 8160,
                actual: 8161
            })
        ));
        // The ceiling itself is allowed (255 blocks is the format's limit).
        assert_eq!(
            HkdfSha256
                .derive(255 * 32, None, b"ikm", b"")
                .unwrap()
                .len(),
            8160
        );
        // Zero output is a legal (and empty) derivation.
        assert!(HkdfSha256.derive(0, None, b"ikm", b"").unwrap().is_empty());
    }

    /// The family profile: a hash made here verifies with the same parameters
    /// and carries them in the PHC string.
    #[test]
    fn argon2id_phc_round_trip() {
        let phc = ARGON2ID.hash(b"correct horse").unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(ARGON2ID.verify(&phc, b"correct horse").is_ok());
        assert!(ARGON2ID.verify(&phc, b"wrong").is_err());
        assert_eq!(Argon2id::new().memory_kib(), 19_456);
        assert_eq!(ARGON2ID.iterations(), 2);
        assert_eq!(ARGON2ID.parallelism(), 1);
    }

    /// Negative controls: each guard must be able to fail.
    #[test]
    fn wrong_sizes_and_tampered_tags_fail() {
        let key32 = [0u8; 32];
        let key24 = [0u8; 24];
        let nonce = [0u8; 12];
        // AES-GCM with a 24-byte key is a length error, not a silent AES-192.
        assert!(matches!(
            Aes256Gcm.seal(&key24, &nonce, b"", b"x"),
            Err(Error::InvalidLength { what: "key", .. })
        ));
        // A tampered tag must fail to open.
        let mut sealed = Aes256Gcm.seal(&key32, &nonce, b"aad", b"pt").unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(matches!(
            Aes256Gcm.open(&key32, &nonce, b"aad", &sealed),
            Err(Error::Authentication)
        ));
        // A changed AAD must fail to open.
        let sealed = Aes256Gcm.seal(&key32, &nonce, b"aad", b"pt").unwrap();
        assert!(matches!(
            Aes256Gcm.open(&key32, &nonce, b"different", &sealed),
            Err(Error::Authentication)
        ));
        // Same for ChaCha20-Poly1305.
        let sealed = ChaCha20Poly1305
            .seal(&key32, &nonce, b"aad", b"pt")
            .unwrap();
        assert!(matches!(
            ChaCha20Poly1305.open(&key32, &nonce, b"other", &sealed),
            Err(Error::Authentication)
        ));
    }
}
