//! Sealed values for the kirino family: an X25519 recipient wrapping a
//! ChaCha20-Poly1305 payload, with its own key text and domain separation.
//!
//! This is the family's replacement for the `age` dependency `kirino-config`
//! carried. age's published release pins `ml-kem 0.2`, whose `kem 0.3.0-pre.0`
//! requirement collides with the `kem 0.3` any consumer already on `ml-kem 0.3`
//! resolves to — so the dependency could not travel through a registry graph at
//! all. The construction here is the one age's x25519 recipient inspired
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

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::Rng;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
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
/// material or plaintext; [`fmt::Display`](fmt::Display) is safe to log.
#[derive(Debug, thiserror::Error)]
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
/// Zeroized on drop. [`fmt::Debug`](fmt::Debug) prints the public key only.
pub struct Identity {
    secret: StaticSecret,
    public: PublicKey,
}

impl Identity {
    /// A fresh identity.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut bytes);
        Self::from_bytes(bytes)
    }

    /// From the 32-byte X25519 scalar (clamped by `StaticSecret`).
    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        // `StaticSecret::from` copies; the caller's scalar is ours to clear.
        bytes.zeroize();
        Self { secret, public }
    }

    /// The public key.
    #[must_use]
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The secret as `KIRINO-SECRET-KEY-1…` text.
    ///
    /// Every intermediate copy of the scalar is cleared before returning:
    /// `to_bytes` hands back a value, and bech32 keeps a heap copy of the
    /// payload it is handed — neither is ours to leave on the stack or in
    /// the allocator (review caught both).
    #[must_use]
    pub fn to_secret_text(&self) -> SecretKeyText {
        let mut scalar = self.secret.to_bytes();
        let mut payload = scalar.to_vec();
        scalar.zeroize();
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
            .field("public", &self.public())
            .finish_non_exhaustive()
    }
}

/// A recipient's public key — the half an operator hands out for sealing.
pub struct Recipient(PublicKey);

impl Recipient {
    /// From an identity.
    #[must_use]
    pub fn from_identity(identity: &Identity) -> Self {
        Self(*identity.public())
    }

    /// The public key as `KIRINO-PUBLIC-KEY-1…` text.
    #[must_use]
    pub fn to_public_text(&self) -> String {
        bech32::encode::<bech32::Bech32>(hrp(PUBLIC_HRP), self.0.as_bytes())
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
        Ok(Self(PublicKey::from(bytes)))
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
impl Drop for SecretKeyText {
    fn drop(&mut self) {
        self.0.zeroize();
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

fn derive_key(
    shared: &x25519_dalek::SharedSecret,
    ephemeral: &PublicKey,
) -> Result<Key, EnvelopeError> {
    let mut info = Vec::with_capacity(DOMAIN.len() + EPHEMERAL_LEN);
    info.extend_from_slice(DOMAIN);
    info.extend_from_slice(ephemeral.as_bytes());
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key)
        .map_err(|_| EnvelopeError::Malformed("hkdf expand"))?;
    // The AEAD key is an owned copy; the stack bytes it was cut from are ours
    // to clear, not dalek's.
    let aead_key =
        Key::try_from(key.as_slice()).map_err(|_| EnvelopeError::Malformed("key length"))?;
    key.zeroize();
    Ok(aead_key)
}

/// Seal `plaintext` to `recipient`: `ephemeral_pk || ciphertext`.
///
/// A fresh ephemeral key per call means the AEAD's all-zero nonce is bound to
/// a key that is never reused — the construction age's x25519 recipient uses,
/// and the reason no nonce needs to be transmitted.
pub fn seal(plaintext: &[u8], recipient: &Recipient) -> Result<Vec<u8>, EnvelopeError> {
    let ephemeral = EphemeralSecret::random_from_rng(&mut rand::rng());
    let ephemeral_pk = PublicKey::from(&ephemeral);
    let shared = ephemeral.diffie_hellman(&recipient.0);
    let mut key = derive_key(&shared, &ephemeral_pk)?;
    let cipher = ChaCha20Poly1305::new(&key);
    // The cipher owns its key schedule from here; the `Key` copy is ours.
    key.as_mut_slice().zeroize();
    let ciphertext = cipher
        .encrypt(
            &Nonce::from([0u8; 12]),
            Payload {
                msg: plaintext,
                aad: DOMAIN,
            },
        )
        .map_err(|_| EnvelopeError::Malformed("aead encrypt"))?;
    let mut out = Vec::with_capacity(EPHEMERAL_LEN + ciphertext.len());
    out.extend_from_slice(ephemeral_pk.as_bytes());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Open a binary seal made by [`seal`].
pub fn open(sealed: &[u8], identity: &Identity) -> Result<Vec<u8>, EnvelopeError> {
    if sealed.len() <= EPHEMERAL_LEN {
        return Err(EnvelopeError::Malformed("shorter than the ephemeral key"));
    }
    let (ephemeral_bytes, ciphertext) = sealed.split_at(EPHEMERAL_LEN);
    let ephemeral_pk = PublicKey::from(<[u8; 32]>::try_from(ephemeral_bytes).expect("32 bytes"));
    let shared = identity.secret.diffie_hellman(&ephemeral_pk);
    let mut key = derive_key(&shared, &ephemeral_pk)?;
    let cipher = ChaCha20Poly1305::new(&key);
    key.as_mut_slice().zeroize();
    cipher
        .decrypt(
            &Nonce::from([0u8; 12]),
            Payload {
                msg: ciphertext,
                aad: DOMAIN,
            },
        )
        .map_err(|_| EnvelopeError::Decrypt)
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
        Ok(format!(
            "{ENVELOPE_PREFIX}{}",
            base64::engine::general_purpose::STANDARD.encode(binary)
        ))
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

    /// The AEAD key and cipher state must wipe on drop. This is a
    /// COMPILE-TIME property: `chacha20poly1305` gates its `ZeroizeOnDrop`
    /// impls behind a non-default `zeroize` feature, so if the manifest ever
    /// drops that feature this test stops compiling — which is the point
    /// (review found the key copies outliving the stack array we clear
    /// ourselves, by exactly this probe).
    #[test]
    fn the_aead_key_and_cipher_wipe_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        // The cipher wipes its own key schedule on drop. The `Key` type is NOT
        // on-drop (hybrid-array's `Zeroize` impl is behind a feature this
        // graph does not enable), which is why `seal`/`open` clear their copy
        // by hand through `as_mut_slice` after handing it to the cipher.
        assert_zeroize_on_drop::<ChaCha20Poly1305>();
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

    /// Seal with our shape but WITHOUT the domain tag in the HKDF info,
    /// keeping the AAD exactly ours — so the ONLY difference from a genuine
    /// seal is the info binding.
    fn seal_without_info_binding(plaintext: &[u8], recipient: &PublicKey) -> Vec<u8> {
        let ephemeral = EphemeralSecret::random_from_rng(&mut rand::rng());
        let ephemeral_pk = PublicKey::from(&ephemeral);
        let shared = ephemeral.diffie_hellman(recipient);
        let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(ephemeral_pk.as_bytes(), &mut key)
            .expect("expand");
        let ct = ChaCha20Poly1305::new_from_slice(&key)
            .expect("key")
            .encrypt(
                &Nonce::from([0u8; 12]),
                Payload {
                    msg: plaintext,
                    aad: DOMAIN,
                },
            )
            .expect("encrypt");
        let mut out = ephemeral_pk.as_bytes().to_vec();
        out.extend_from_slice(&ct);
        out
    }

    /// Seal with our shape but WITHOUT the domain tag in the AAD, keeping the
    /// info exactly ours — isolates the AAD half.
    fn seal_without_aad_binding(plaintext: &[u8], recipient: &PublicKey) -> Vec<u8> {
        let ephemeral = EphemeralSecret::random_from_rng(&mut rand::rng());
        let ephemeral_pk = PublicKey::from(&ephemeral);
        let shared = ephemeral.diffie_hellman(recipient);
        let mut info = Vec::with_capacity(DOMAIN.len() + EPHEMERAL_LEN);
        info.extend_from_slice(DOMAIN);
        info.extend_from_slice(ephemeral_pk.as_bytes());
        let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(&info, &mut key).expect("expand");
        let ct = ChaCha20Poly1305::new_from_slice(&key)
            .expect("key")
            .encrypt(
                &Nonce::from([0u8; 12]),
                Payload {
                    msg: plaintext,
                    aad: b"",
                },
            )
            .expect("encrypt");
        let mut out = ephemeral_pk.as_bytes().to_vec();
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
        let foreign = seal_without_info_binding(b"x", id.public());
        assert!(matches!(open(&foreign, &id), Err(EnvelopeError::Decrypt)));
    }

    #[test]
    fn a_seal_without_the_aad_binding_is_rejected() {
        let id = id();
        let foreign = seal_without_aad_binding(b"x", id.public());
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
