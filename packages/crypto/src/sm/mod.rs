//! ShangMi algorithms — SM2, SM3, SM4 (feature `sm`).
//!
//! Off by default. Enabling it adds `sm2`, `sm3`, `sm4`, `ctr`, `cbc`, `ghash`,
//! and `subtle` to the graph; the feasibility study verified that these pull
//! **no new transitive dependencies** into the workspace, and that no version
//! line is duplicated.
//!
//! # Three differences this module refuses to hide
//!
//! SM2 is not "ECDSA with a different curve", and a facade that pretends it is
//! will produce signatures nobody else can verify. The differences, all visible
//! in this module's API:
//!
//! 1. **SM2 needs a user id (`distid`).** The signature covers
//!    `Z = SM3(ENTLA ‖ ID ‖ a ‖ b ‖ xG ‖ yG ‖ xA ‖ yA)`, so the verifier must
//!    know the same identity the signer used. `sm2 0.14` has **no default**
//!    — every constructor takes the id. This crate supplies the national
//!    standard's example value `1234567812345678` as [`DEFAULT_USER_ID`] and
//!    lets every entry point override it; signing with one id and verifying
//!    with another fails, which is the behaviour the standard requires.
//! 2. **SM2 signatures have two encodings.** `Raw` is `r ‖ s` (64 bytes); `Der`
//!    is the ASN.1 form. [`Sm2Signer`] and [`Sm2Verifier`] each carry a
//!    [`SigEncoding`] and say which they emit and accept.
//! 3. **SM2 public-key encryption has two layouts.** `C1C3C2` (modern,
//!    OpenSSL's and GB/T 32918.4-2016's order) and `C1C2C3` (the older order).
//!    [`Sm2PkeMode`] is a parameter of every PKE call, not a compiled-in
//!    choice. PKE has no AAD input upstream, so this crate does not offer one
//!    either — a domain tag must be added by the caller, outside the ciphertext.
//!
//! # What is not here: SM2 key exchange
//!
//! GB/T 32918.3-2016 key exchange is **not implemented**, because `sm2 0.14`
//! does not implement it (its README keeps `SM2KEP` as an unchecked box). This
//! crate does not carry a half-measure: [`Sm2Kex`] exists only to answer
//! [`Error::Unsupported`], and [`crate::registry::StaticRegistry`] returns
//! `None` for [`KEX_SM2`](crate::alg::KEX_SM2). SM2 key exchange is six steps
//! with `ZA`/`ZB` and a cofactor check, so it is also not expressible in the
//! one-step [`Kex`] trait. Implementing it is its own slice, with GM/T 0003
//! vectors and cross-validation against another implementation.
//!
//! # SM4 modes
//!
//! * [`Sm4Gcm`] — Galois/Counter, written in [`gcm`] for the reason stated
//!   there (`aes-gcm` forbids non-AES ciphers).
//! * [`Sm4CbcEtm`] — CBC with encrypt-then-MAC: CBC under SM4, then HMAC-SM3
//!   over `IV ‖ ciphertext ‖ AAD`. Encrypt-then-MAC (rather than
//!   MAC-then-encrypt) is what makes a padding oracle in the CBC layer
//!   unreachable from the decrypt path.
//! * [`Sm4Ctr`] — plain CTR, **unauthenticated**. It is reachable by identifier
//!   because deployed data may use it, and [`Aead::is_authenticated`] answers
//!   `false` so a caller that reached for it through the `aead/` family sees
//!   what it got.

pub mod gcm;

pub use gcm::{Sm4Gcm, GCM_NONCE_LEN, GCM_TAG_LEN, SM4_BLOCK_LEN, SM4_KEY_LEN};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::alg::{
    Aead, AlgId, Digest, Error, Kex, Result, SigEncoding, Signer, Sm2PkeMode, Verifier,
    AEAD_SM4_CBC_ETM, AEAD_SM4_CTR, HASH_SM3, KEX_SM2, SIG_SM2_SM3,
};

/// The national standard's example user id, used when a caller does not
/// supply one.
///
/// **This is an example value from GB/T 32918.2, not a policy choice.** Two
/// systems that both use it will verify each other's signatures, which is
/// convenient and also means the id provides no binding at all. A caller that
/// cares which system signed should pass its own identity.
pub const DEFAULT_USER_ID: &str = "1234567812345678";

// --- SM3 ------------------------------------------------------------------

/// SM3 (GB/T 32905-2016).
#[derive(Clone, Copy, Debug, Default)]
pub struct Sm3;

impl Digest for Sm3 {
    fn alg(&self) -> AlgId {
        HASH_SM3
    }

    fn digest(&self, msg: &[u8]) -> Vec<u8> {
        use sm3::Digest as _;
        sm3::Sm3::digest(msg).to_vec()
    }

    fn digest_len(&self) -> usize {
        32
    }

    fn block_len(&self) -> usize {
        64
    }
}

/// HMAC-SM3, the keyed MAC used by [`Sm4CbcEtm`].
#[derive(Clone, Copy, Debug, Default)]
struct HmacSm3;

impl HmacSm3 {
    fn mac(key: &[u8], msg: &[u8]) -> Vec<u8> {
        use hmac::{Hmac, KeyInit, Mac as _};
        // `KeyInit::new_from_slice` cannot fail here: the SM3 block size is 64
        // bytes, so any key length is accepted. The `Result` belongs to the
        // generic trait signature, not to a condition that can occur.
        let mut m = <Hmac<sm3::Sm3> as KeyInit>::new_from_slice(key)
            .expect("HMAC accepts keys of every length");
        m.update(msg);
        m.finalize().into_bytes().to_vec()
    }
}

// --- SM4-CBC with encrypt-then-MAC ---------------------------------------

/// SM4-CBC with HMAC-SM3 over `IV ‖ ciphertext ‖ AAD` (encrypt-then-MAC).
///
/// The seal format is `ciphertext ‖ tag(32)`; the IV is derived from the key
/// and the caller's nonce as `SM4_K(nonce)` so that the AAD and the IV are
/// bound to the same inputs. A caller-supplied IV is not taken, because the
/// most common CBC failure is a repeated IV and deriving it from the nonce puts
/// that decision in one place.
///
/// The MAC key is derived from the encryption key with a domain-separated
/// SM4 encryption of a fixed label, so seal and open need only one key from the
/// caller while the two uses still use distinct keys.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sm4CbcEtm;

impl Sm4CbcEtm {
    /// The MAC key and the CBC IV, derived once from the caller's key.
    fn subkeys(key: &[u8; SM4_KEY_LEN], nonce: &[u8; 16]) -> ([u8; 32], [u8; 16]) {
        use cipher::BlockCipherEncrypt as _;
        use cipher::KeyInit as _;
        let cipher = sm4::Sm4::new(key.into());

        // MAC key: two SM4 encryptions of distinct labels.
        let mut mac_key = [0u8; 32];
        for (i, label) in [
            b"kirino-sm4cbc-etm mac-key 0",
            b"kirino-sm4cbc-etm mac-key 1",
        ]
        .iter()
        .enumerate()
        {
            let mut block = cipher::Block::<sm4::Sm4>::default();
            block.copy_from_slice(&label[..16]);
            cipher.encrypt_block(&mut block);
            mac_key[i * 16..(i + 1) * 16].copy_from_slice(&block[..]);
        }

        // IV: SM4_K(nonce), so a repeated nonce is the only way to repeat it.
        let mut iv = cipher::Block::<sm4::Sm4>::default();
        iv.copy_from_slice(nonce);
        cipher.encrypt_block(&mut iv);
        let mut iv_out = [0u8; 16];
        iv_out.copy_from_slice(&iv[..]);
        (mac_key, iv_out)
    }

    /// Encrypt `plaintext`; returns `ciphertext ‖ HMAC-SM3(IV ‖ ciphertext ‖ AAD)`.
    ///
    /// CBC requires a block-aligned input, so `plaintext` is PKCS#7-padded to a
    /// multiple of 16. The padding is inside the MAC, which is what removes the
    /// padding oracle: a decryption never inspects padding until the tag has
    /// already been checked.
    fn seal_raw(
        key: &[u8; SM4_KEY_LEN],
        nonce: &[u8; 16],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        use cbc::cipher::block_padding::Pkcs7;
        use cbc::cipher::{BlockModeEncrypt as _, KeyIvInit};

        let (mut mac_key, iv) = Self::subkeys(key, nonce);
        // CBC encrypts whole blocks, so PKCS#7 pad first. The padding is inside
        // the MAC that follows, which is what makes the decrypt path unable to
        // leak a padding oracle: the tag is judged before padding is examined.
        let encrypted = cbc::Encryptor::<sm4::Sm4>::new(key.into(), &iv.into())
            .encrypt_padded_vec::<Pkcs7>(plaintext);

        let mut mac_input = Vec::with_capacity(16 + encrypted.len() + aad.len());
        mac_input.extend_from_slice(&iv);
        mac_input.extend_from_slice(&encrypted);
        mac_input.extend_from_slice(aad);
        let tag = HmacSm3::mac(&mac_key, &mac_input);

        let mut out = encrypted;
        out.extend_from_slice(&tag);
        mac_key.zeroize();
        mac_input.zeroize();
        Ok(out)
    }

    /// Verify then decrypt. The tag is checked before any padding is examined.
    fn open_raw(
        key: &[u8; SM4_KEY_LEN],
        nonce: &[u8; 16],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>> {
        use cbc::cipher::block_padding::Pkcs7;
        use cbc::cipher::{BlockModeDecrypt as _, KeyIvInit};

        const TAG: usize = 32;
        if sealed.len() < TAG + 16 {
            return Err(Error::length("ciphertext", TAG + 16, sealed.len()));
        }
        let (ciphertext, tag) = sealed.split_at(sealed.len() - TAG);
        if ciphertext.len() % 16 != 0 {
            return Err(Error::Malformed("CBC ciphertext is not block-aligned"));
        }
        let (mut mac_key, iv) = Self::subkeys(key, nonce);
        let mut mac_input = Vec::with_capacity(16 + ciphertext.len() + aad.len());
        mac_input.extend_from_slice(&iv);
        mac_input.extend_from_slice(ciphertext);
        mac_input.extend_from_slice(aad);
        let expected = HmacSm3::mac(&mac_key, &mac_input);
        mac_key.zeroize();
        // Encrypt-then-MAC means the comparison comes before any decryption.
        if !bool::from(expected.ct_eq(tag)) {
            return Err(Error::Authentication);
        }
        cbc::Decryptor::<sm4::Sm4>::new(key.into(), &iv.into())
            .decrypt_padded_vec::<Pkcs7>(ciphertext)
            .map_err(|_| Error::Malformed("CBC padding invalid"))
    }
}

impl Aead for Sm4CbcEtm {
    fn alg(&self) -> AlgId {
        AEAD_SM4_CBC_ETM
    }

    fn seal(&self, key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let key: &[u8; SM4_KEY_LEN] = key
            .try_into()
            .map_err(|_| Error::length("key", SM4_KEY_LEN, key.len()))?;
        let nonce: &[u8; 16] = nonce
            .try_into()
            .map_err(|_| Error::length("nonce", 16, nonce.len()))?;
        Self::seal_raw(key, nonce, aad, plaintext)
    }

    fn open(&self, key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let key: &[u8; SM4_KEY_LEN] = key
            .try_into()
            .map_err(|_| Error::length("key", SM4_KEY_LEN, key.len()))?;
        let nonce: &[u8; 16] = nonce
            .try_into()
            .map_err(|_| Error::length("nonce", 16, nonce.len()))?;
        Self::open_raw(key, nonce, aad, ciphertext)
    }

    fn key_len(&self) -> usize {
        SM4_KEY_LEN
    }

    fn nonce_len(&self) -> usize {
        16
    }

    fn tag_len(&self) -> usize {
        32
    }

    fn is_authenticated(&self) -> bool {
        true
    }
}

// --- SM4-CTR -------------------------------------------------------------

/// SM4-CTR: a stream cipher with **no authentication**.
///
/// Present because the identifier `aead/sm4-ctr` names a mode deployed systems
/// use, and a caller reaching for it through the AEAD family should get an
/// implementation that says so rather than a substitute. [`is_authenticated`]
/// returns `false`; treat the output as confidential but not
/// tamper-evident, and add a MAC (or switch to [`Sm4Gcm`]) if that matters.
///
/// [`is_authenticated`]: Aead::is_authenticated
#[derive(Clone, Copy, Debug, Default)]
pub struct Sm4Ctr;

impl Aead for Sm4Ctr {
    fn alg(&self) -> AlgId {
        AEAD_SM4_CTR
    }

    fn seal(&self, key: &[u8], nonce: &[u8], _aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let key: &[u8; SM4_KEY_LEN] = key
            .try_into()
            .map_err(|_| Error::length("key", SM4_KEY_LEN, key.len()))?;
        let nonce: &[u8; 16] = nonce
            .try_into()
            .map_err(|_| Error::length("nonce", 16, nonce.len()))?;
        use cipher::{KeyIvInit, StreamCipher};
        let mut stream = ctr::Ctr128BE::<sm4::Sm4>::new(key.into(), nonce.into());
        let mut out = plaintext.to_vec();
        stream.apply_keystream(&mut out);
        Ok(out)
    }

    fn open(&self, key: &[u8], nonce: &[u8], _aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        // CTR is its own inverse. The `_aad` parameter is accepted and ignored
        // because the trait shape is shared; it is documented as not
        // authenticated rather than silently dropped.
        self.seal(key, nonce, &[], ciphertext)
    }

    fn key_len(&self) -> usize {
        SM4_KEY_LEN
    }

    fn nonce_len(&self) -> usize {
        16
    }

    fn tag_len(&self) -> usize {
        0
    }

    fn is_authenticated(&self) -> bool {
        false
    }
}

// --- SM2 signature --------------------------------------------------------

/// A SM2 signature implementation bound to one user id.
///
/// Unlike the classical algorithms, this type carries state — the identity —
/// because the identity is an input to the signature and not an afterthought.
/// Two instances with different user ids are different signature schemes.
#[derive(Clone, Debug)]
pub struct Sm2Signer {
    user_id: String,
    encoding: SigEncoding,
    secret_key: Option<Vec<u8>>,
}

impl Sm2Signer {
    /// An implementation bound to `user_id`, emitting `encoding`, with no key.
    ///
    /// This is what the registry returns: keyless, so it can be a shared
    /// `&dyn Signer`. Use [`sign_with`](Self::sign_with) to sign.
    ///
    /// The user id is a `&str` because `sm2 0.14` takes it as one (it is
    /// length-prefixed as `ENTLA = 8 * len` and hashed as its UTF-8 bytes), and
    /// because a `str` is where an identity naturally lives.
    #[must_use]
    pub fn new(user_id: &str, encoding: SigEncoding) -> Self {
        Self {
            user_id: user_id.to_owned(),
            encoding,
            secret_key: None,
        }
    }

    /// An implementation bound to a 32-byte secret key.
    #[must_use]
    pub fn with_secret_key(secret_key: &[u8], user_id: &str, encoding: SigEncoding) -> Self {
        Self {
            user_id: user_id.to_owned(),
            encoding,
            secret_key: Some(secret_key.to_vec()),
        }
    }

    /// The user id this implementation signs with.
    #[must_use]
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// Sign `msg` under `secret_key` (32 bytes) with this instance's user id.
    pub fn sign_with(&self, secret_key: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        use sm2::dsa::signature::Signer as _;
        use sm2::dsa::SigningKey;

        let sk = SigningKey::from_slice(&self.user_id, secret_key)
            .map_err(|_| Error::Malformed("not a valid SM2 secret key"))?;
        let signature: sm2::dsa::Signature = sk.sign(msg);
        match self.encoding {
            SigEncoding::Raw => Ok(signature.to_bytes().to_vec()),
            SigEncoding::Der => Ok(signature.to_der().as_bytes().to_vec()),
        }
    }

    /// The public key (SEC1 uncompressed, 65 bytes) for `secret_key`.
    pub fn public_key_of(&self, secret_key: &[u8]) -> Result<Vec<u8>> {
        use sm2::dsa::SigningKey;
        let sk = SigningKey::from_slice(&self.user_id, secret_key)
            .map_err(|_| Error::Malformed("not a valid SM2 secret key"))?;
        Ok(sk.verifying_key().to_sec1_bytes().to_vec())
    }
}

impl Signer for Sm2Signer {
    fn alg(&self) -> AlgId {
        SIG_SM2_SM3
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        match &self.secret_key {
            Some(sk) => self.sign_with(sk, msg),
            None => Err(Error::Unsupported(
                "SM2 signing needs a secret key; use Sm2Signer::sign_with or Sm2Signer::with_secret_key",
            )),
        }
    }

    fn public_key(&self) -> Vec<u8> {
        self.secret_key
            .as_ref()
            .and_then(|sk| self.public_key_of(sk).ok())
            .unwrap_or_default()
    }

    fn sig_len(&self) -> Option<usize> {
        match self.encoding {
            SigEncoding::Raw => Some(64),
            SigEncoding::Der => None,
        }
    }

    fn sig_encoding(&self) -> SigEncoding {
        self.encoding
    }
}

/// Verify SM2 signatures under a stated user id and encoding.
#[derive(Clone, Debug)]
pub struct Sm2Verifier {
    user_id: String,
    encoding: SigEncoding,
    public_key: Option<Vec<u8>>,
}

impl Sm2Verifier {
    /// An implementation bound to `user_id`, accepting `encoding`, with no key.
    #[must_use]
    pub fn new(user_id: &str, encoding: SigEncoding) -> Self {
        Self {
            user_id: user_id.to_owned(),
            encoding,
            public_key: None,
        }
    }

    /// An implementation bound to a SEC1 public key (65 bytes).
    #[must_use]
    pub fn with_public_key(public_key: &[u8], user_id: &str, encoding: SigEncoding) -> Self {
        Self {
            user_id: user_id.to_owned(),
            encoding,
            public_key: Some(public_key.to_vec()),
        }
    }

    /// The user id this implementation verifies under.
    #[must_use]
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// Verify `sig` over `msg` under `public_key` and this instance's id.
    ///
    /// A signature produced under a different user id fails here — that is the
    /// binding the id exists to provide, not an implementation detail.
    pub fn verify_with(&self, public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        use sm2::dsa::signature::Verifier as _;
        use sm2::dsa::{Signature, VerifyingKey};

        let vk = VerifyingKey::from_sec1_bytes(&self.user_id, public_key)
            .map_err(|_| Error::Malformed("not a valid SM2 public key"))?;
        let signature =
            match self.encoding {
                SigEncoding::Raw => Signature::from_slice(sig)
                    .map_err(|_| Error::length("signature", 64, sig.len()))?,
                SigEncoding::Der => Signature::from_der(sig)
                    .map_err(|_| Error::Malformed("not a DER SM2 signature"))?,
            };
        vk.verify(msg, &signature)
            .map_err(|_| Error::Authentication)
    }
}

impl Verifier for Sm2Verifier {
    fn alg(&self) -> AlgId {
        SIG_SM2_SM3
    }

    fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        match &self.public_key {
            Some(pk) => self.verify_with(pk, msg, sig),
            None => Err(Error::Unsupported(
                "SM2 verification needs a public key; use Sm2Verifier::verify_with or Sm2Verifier::with_public_key",
            )),
        }
    }

    fn sig_len(&self) -> Option<usize> {
        match self.encoding {
            SigEncoding::Raw => Some(64),
            SigEncoding::Der => None,
        }
    }

    fn sig_encoding(&self) -> SigEncoding {
        self.encoding
    }
}

/// A process-wide SM2 signer bound to [`DEFAULT_USER_ID`] with raw encoding.
///
/// A `static` rather than a function because the registry hands out shared
/// borrows of implementations; it holds no key, so sharing it is safe. A caller
/// with its own identity builds its own [`Sm2Signer`].
pub static SM2_DEFAULT_SIGNER: std::sync::LazyLock<Sm2Signer> =
    std::sync::LazyLock::new(|| Sm2Signer::new(DEFAULT_USER_ID, SigEncoding::Raw));

/// A process-wide SM2 verifier bound to [`DEFAULT_USER_ID`] with raw encoding.
pub static SM2_DEFAULT_VERIFIER: std::sync::LazyLock<Sm2Verifier> =
    std::sync::LazyLock::new(|| Sm2Verifier::new(DEFAULT_USER_ID, SigEncoding::Raw));

// --- SM2 public-key encryption -------------------------------------------

/// SM2 public-key encryption (GB/T 32918.4-2016).
///
/// Both layouts are available through [`Sm2PkeMode`]. There is **no AAD
/// input**: the upstream primitive has none, and adding one at this layer
/// would mean stuffing it into the plaintext, which changes what a caller's
/// data is. A domain tag belongs outside the ciphertext, added by the caller.
///
/// Encryption is randomised; decryption is deterministic.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sm2Pke;

impl Sm2Pke {
    fn cipher(mode: Sm2PkeMode) -> sm2::pke::Mode {
        match mode {
            Sm2PkeMode::C1C2C3 => sm2::pke::Mode::C1C2C3,
            Sm2PkeMode::C1C3C2 => sm2::pke::Mode::C1C3C2,
        }
    }

    /// Encrypt `msg` to a SEC1 public key (65 bytes).
    pub fn encrypt(public_key: &[u8], mode: Sm2PkeMode, msg: &[u8]) -> Result<Vec<u8>> {
        if msg.is_empty() {
            // The upstream primitive returns an error for an empty message
            // (the KDF has nothing to derive against); surface it as malformed
            // input rather than a mystery failure.
            return Err(Error::Malformed("SM2-PKE cannot encrypt an empty message"));
        }
        // One parse path: `from_sec1_bytes` validates the point, then the mode
        // is applied to the parsed key.
        let parsed = sm2::pke::EncryptingKey::from_sec1_bytes(public_key)
            .map_err(|_| Error::Malformed("not a valid SM2 public key"))?;
        let key = sm2::pke::EncryptingKey::new_with_mode(
            sm2::PublicKey::from_affine(*parsed.as_affine())
                .map_err(|_| Error::Malformed("not a valid SM2 public key"))?,
            Self::cipher(mode),
        );
        // `sm2 0.14` is built on `rand_core 0.10` — the same line
        // `getrandom 0.4` re-exports — so the OS source drops in directly.
        key.encrypt(&mut getrandom::SysRng, msg)
            .map_err(|_| Error::Malformed("SM2-PKE encryption failed"))
    }

    /// Decrypt `ciphertext` with a 32-byte secret key.
    pub fn decrypt(secret_key: &[u8], mode: Sm2PkeMode, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let scalar = sm2::NonZeroScalar::try_from(secret_key)
            .map_err(|_| Error::Malformed("not a valid SM2 secret key"))?;
        let dk = sm2::pke::DecryptingKey::new_with_mode(scalar, Self::cipher(mode));
        dk.decrypt(ciphertext).map_err(|_| Error::Authentication)
    }
}

// --- SM2 key exchange: honestly absent ------------------------------------

/// SM2 key exchange (GB/T 32918.3-2016) — **not implemented**.
///
/// The type exists so that a caller written against the [`Kex`] shape gets a
/// typed, documented refusal instead of a mysterious `None` from somewhere
/// else. Every method returns [`Error::Unsupported`].
///
/// The registry does not return this type: [`crate::registry::StaticRegistry`]
/// answers `None` for [`KEX_SM2`], because a registry hit would suggest an
/// implementation exists.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sm2Kex;

const SM2_KEX_ABSENT: &str =
    "SM2 key exchange (GB/T 32918.3-2016) is not implemented: sm2 0.14 provides DSA and PKE only";

impl Kex for Sm2Kex {
    fn alg(&self) -> AlgId {
        KEX_SM2
    }

    fn generate(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        Err(Error::Unsupported(SM2_KEX_ABSENT))
    }

    /// Absent for the same reason [`generate`](Kex::generate) is: there is no
    /// key exchange to draw a key for.
    // Not pinned by a test: driving this takes an `Rng` stand-in whose
    // trait shape this crate's test helpers do not provide, and the registry
    // already refuses `KEX_SM2` before the type is reachable. The answer is a
    // constant with no logic behind it.
    fn generate_with(&self, _rng: &mut dyn crate::alg::Rng) -> Result<(Vec<u8>, Vec<u8>)> {
        Err(Error::Unsupported(SM2_KEX_ABSENT))
    }

    fn public_key(&self, _secret: &[u8]) -> Result<Vec<u8>> {
        Err(Error::Unsupported(SM2_KEX_ABSENT))
    }

    fn agree(&self, _secret: &[u8], _peer_public: &[u8]) -> Result<Vec<u8>> {
        Err(Error::Unsupported(SM2_KEX_ABSENT))
    }

    fn key_len(&self) -> usize {
        32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex8(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// GB/T 32905-2016 example: SM3("abc").
    #[test]
    fn sm3_known_vector() {
        assert_eq!(
            hex::encode(Sm3.digest(b"abc")),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
        assert_eq!(Sm3.digest_len(), 32);
        assert_eq!(Sm3.block_len(), 64);
    }

    /// GB/T 32907-2016 A.1: one round of SM4 on the standard block.
    #[test]
    fn sm4_block_known_vector() {
        use cipher::{Block, BlockCipherEncrypt, KeyInit};
        let key = hex8("0123456789abcdeffedcba9876543210");
        let cipher = sm4::Sm4::new(key.as_slice().try_into().unwrap());
        let mut block = Block::<sm4::Sm4>::default();
        block.copy_from_slice(&hex8("0123456789abcdeffedcba9876543210"));
        cipher.encrypt_block(&mut block);
        assert_eq!(hex::encode(&block[..]), "681edf34d206965e86b3e94f536e4246");
    }

    /// SM4-CTR round-trips and is its own inverse. The known-answer comparison
    /// against OpenSSL's `sm4-ctr` lives in `tests/sm4_modes.rs`, where it can
    /// state the exact `openssl enc` invocation.
    #[test]
    fn sm4_ctr_round_trips_and_is_its_own_inverse() {
        let key = hex8("0123456789abcdeffedcba9876543210");
        let iv = [0u8; 16];
        let pt = b"the quick brown fox jumps over the lazy dog";
        let sealed = Sm4Ctr.seal(&key, &iv, b"", pt).unwrap();
        assert_ne!(sealed, pt.to_vec());
        assert_eq!(Sm4Ctr.open(&key, &iv, b"", &sealed).unwrap(), pt);
        assert!(!Sm4Ctr.is_authenticated());
        assert_eq!(Sm4Ctr.tag_len(), 0);
    }

    /// SM4-CBC-ETM round-trips, and the encrypt-then-MAC order is real: a
    /// tampered ciphertext fails before any padding is examined, and the same
    /// nonce with different AAD yields a different tag.
    #[test]
    fn sm4_cbc_etm_round_trips_and_detects_tampering() {
        let key = [0x5au8; 16];
        let nonce = [0xa5u8; 16];
        let pt = b"a message that is not a multiple of sixteen bytes";
        let sealed = Sm4CbcEtm.seal(&key, &nonce, b"aad", pt).unwrap();
        assert_eq!(Sm4CbcEtm.open(&key, &nonce, b"aad", &sealed).unwrap(), pt);

        // Flip a ciphertext bit: the tag catches it.
        let mut bad = sealed.clone();
        bad[0] ^= 0x01;
        assert!(matches!(
            Sm4CbcEtm.open(&key, &nonce, b"aad", &bad),
            Err(Error::Authentication)
        ));
        // Flip a tag bit.
        let last = sealed.len() - 1;
        let mut bad = sealed.clone();
        bad[last] ^= 0x01;
        assert!(matches!(
            Sm4CbcEtm.open(&key, &nonce, b"aad", &bad),
            Err(Error::Authentication)
        ));
        // Different AAD fails.
        assert!(matches!(
            Sm4CbcEtm.open(&key, &nonce, b"other", &sealed),
            Err(Error::Authentication)
        ));
        // A different nonce fails (the IV is derived from it).
        assert!(matches!(
            Sm4CbcEtm.open(&key, &[0u8; 16], b"aad", &sealed),
            Err(Error::Authentication)
        ));
    }

    /// Upstream `sm2` test vector (`tests/sm2dsa.rs`): verify a signature
    /// produced by OpenSSL's `pkeyutl -digest sm3 -pkeyopt distid:...`.
    ///
    /// The vector carries its user id, which is what makes it useful here: the
    /// same signature must fail under any other id.
    #[test]
    fn sm2_signature_upstream_vector() {
        let public = hex8(
            "0408D77AE04C01CC4C1104360DD8AF6B6F7DF334283D7C1A6AFD5652407B87BEE5014E2A57C36C150D16324DC664E31E6432359609C4E79847A5B161C8C7364C8A",
        );
        let id = "example@rustcrypto.org";
        let sig = hex8(
            "d1dcccedd9fb785e0f67c16b7c52901625c0b69de9bca2144acc7be713cad2fcf7d1eae6e3a157b36c65f672f738ca8b46298bf149a6510072c431b49cd88b1c",
        );
        let verifier = Sm2Verifier::new(id, SigEncoding::Raw);
        assert!(verifier.verify_with(&public, b"testing", &sig).is_ok());

        // The same signature under a different user id must fail: this is the
        // distid binding, and the negative control for it.
        let wrong = Sm2Verifier::new(DEFAULT_USER_ID, SigEncoding::Raw);
        assert!(matches!(
            wrong.verify_with(&public, b"testing", &sig),
            Err(Error::Authentication)
        ));
        // A different message must fail.
        assert!(matches!(
            verifier.verify_with(&public, b"tesping", &sig),
            Err(Error::Authentication)
        ));
    }

    /// Sign/verify round trip with both encodings and the id override.
    #[test]
    fn sm2_sign_verify_both_encodings() {
        let sk = hex8("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        for encoding in [SigEncoding::Raw, SigEncoding::Der] {
            let signer = Sm2Signer::new(DEFAULT_USER_ID, encoding);
            let public = signer.public_key_of(&sk).unwrap();
            let sig = signer.sign_with(&sk, b"message").unwrap();
            match encoding {
                SigEncoding::Raw => assert_eq!(sig.len(), 64),
                SigEncoding::Der => assert!(sig.len() > 64),
            }
            let verifier = Sm2Verifier::new(DEFAULT_USER_ID, encoding);
            assert!(verifier.verify_with(&public, b"message", &sig).is_ok());
            // Cross-encoding must not verify by accident.
            let other = match encoding {
                SigEncoding::Raw => SigEncoding::Der,
                SigEncoding::Der => SigEncoding::Raw,
            };
            assert!(Sm2Verifier::new(DEFAULT_USER_ID, other)
                .verify_with(&public, b"message", &sig)
                .is_err());
        }
    }

    /// A caller-supplied user id is honoured end to end, and an id the signer
    /// did not use is refused.
    #[test]
    fn sm2_user_id_is_honoured_and_can_be_overridden() {
        let sk = hex8("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        let signer = Sm2Signer::new("tenant-a", SigEncoding::Raw);
        let public = signer.public_key_of(&sk).unwrap();
        let sig = signer.sign_with(&sk, b"payload").unwrap();

        assert!(Sm2Verifier::new("tenant-a", SigEncoding::Raw)
            .verify_with(&public, b"payload", &sig)
            .is_ok());
        assert!(matches!(
            Sm2Verifier::new("tenant-b", SigEncoding::Raw).verify_with(&public, b"payload", &sig),
            Err(Error::Authentication)
        ));
        assert!(matches!(
            SM2_DEFAULT_VERIFIER.verify_with(&public, b"payload", &sig),
            Err(Error::Authentication)
        ));
    }

    /// Upstream `sm2` PKE vector (`tests/sm2pke.rs`): decrypt a C1C3C2
    /// ciphertext produced by OpenSSL's `pkeyutl -encrypt`.
    #[test]
    fn sm2_pke_upstream_vector() {
        let sk = hex8("3DDD2A3679BF6F1DFC3B49D3E99114718E48EC170EB4E4D3A82052DAB19E8B50");
        let ct = hex8(
            "041ed68db303f5bc6bce516d5a62e1cd16781d3007df6864d970a56d46a6cecca0e0d33bfc71e78c440ae6afeef1a18cce473b3e27002189a058ddadc9182c80a3f13be66476ba6ef66d95a7fb11f30de441b3b66d566e48348bd830e584e7ec37f9b704ef32eba9055c",
        );
        assert_eq!(
            Sm2Pke::decrypt(&sk, Sm2PkeMode::C1C3C2, &ct).unwrap(),
            b"plaintext"
        );
        // The other layout must not decrypt these bytes.
        assert!(Sm2Pke::decrypt(&sk, Sm2PkeMode::C1C2C3, &ct).is_err());
    }

    /// Both layouts round-trip through this crate's own API.
    #[test]
    fn sm2_pke_round_trips_both_modes() {
        let sk = hex8("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
        let scalar = sm2::NonZeroScalar::try_from(sk.as_slice()).unwrap();
        let pk = sm2::PublicKey::from_secret_scalar(&scalar);
        let pk = pk.to_sec1_bytes();
        for mode in [Sm2PkeMode::C1C2C3, Sm2PkeMode::C1C3C2] {
            let ct = Sm2Pke::encrypt(&pk, mode, b"secret").unwrap();
            assert_eq!(Sm2Pke::decrypt(&sk, mode, &ct).unwrap(), b"secret");
        }
        // An empty message is rejected, not silently encrypted.
        assert!(matches!(
            Sm2Pke::encrypt(&pk, Sm2PkeMode::C1C3C2, b""),
            Err(Error::Malformed(_))
        ));
        // A tampered ciphertext fails, and does not silently return.
        let ct = Sm2Pke::encrypt(&pk, Sm2PkeMode::C1C3C2, b"secret").unwrap();
        let mut bad = ct.clone();
        let n = bad.len() - 1;
        bad[n] ^= 0x01;
        assert!(Sm2Pke::decrypt(&sk, Sm2PkeMode::C1C3C2, &bad).is_err());
    }

    /// SM2 key exchange is absent, and says so.
    #[test]
    fn sm2_kex_is_unsupported_not_faked() {
        let kex = Sm2Kex;
        assert_eq!(kex.alg(), KEX_SM2);
        for r in [
            kex.generate().map(|_| ()),
            kex.public_key(&[0u8; 32]).map(|_| ()),
            kex.agree(&[0u8; 32], &[0u8; 32]).map(|_| ()),
        ] {
            match r {
                Err(Error::Unsupported(msg)) => assert!(msg.contains("GB/T 32918.3")),
                other => panic!("SM2-KEX must be Unsupported, got {other:?}"),
            }
        }
        // And the registry does not offer it at all.
        use crate::registry::{Registry, StaticRegistry};
        assert!(StaticRegistry.kex(KEX_SM2).is_none());
    }
}
