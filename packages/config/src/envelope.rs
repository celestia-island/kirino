//! The `kx:v1:` value envelope.
//!
//! A value in the configuration file (or in a declared environment variable)
//! that starts with [`ENVELOPE_PREFIX`] is a sealed envelope, base64-encoded,
//! and is opened with the store's identity before the service sees it.
//! Anything else is a plaintext value.
//!
//! The construction is [`kirino_envelope`]'s — the family's own X25519 +
//! ChaCha20-Poly1305 seal. This module is the thin adapter that binds it to
//! the store's error type and escape rule; the cryptography lives upstream so
//! any other family member can seal a value the same way.
//!
//! The envelope carries its version so a future algorithm change is a new tag
//! rather than a silent reinterpretation: `kx:v2:` would be added beside
//! `kx:v1:` and both would open, while an unknown version is a hard error.

use kirino_envelope::EnvelopeError;

use crate::error::ConfigError;

/// The prefix that marks a value as a sealed envelope.
pub const ENVELOPE_PREFIX: &str = kirino_envelope::ENVELOPE_PREFIX;

/// The escape for a value that genuinely begins with [`ENVELOPE_PREFIX`].
///
/// Config values are credential material often enough that "the value happens
/// to start with `kx:v1:`" cannot be a value we simply cannot express: writing
/// `plain:kx:v1:…` stores the literal remainder. Without this, the only way to
/// carry such a value would be to encode it, which the service would then have
/// to know about.
pub const LITERAL_PREFIX: &str = "plain:";

/// Whether a raw configuration value is sealed.
#[must_use]
pub fn is_sealed(raw: &str) -> bool {
    kirino_envelope::is_sealed(raw) || raw.trim_start().starts_with("age:")
}

/// An identity, as the store holds it.
pub type Identity = kirino_envelope::Identity;

/// A recipient's public key, for sealing.
pub type Recipient = kirino_envelope::Recipient;

fn map_error(key: &str, error: EnvelopeError) -> ConfigError {
    match error {
        // A prefix that names another version is reported as such, so an
        // operator sees "v9 is not a version I know" rather than "decrypt
        // failed" — the one place the distinction is worth keeping.
        // Everything else collapses to one value-free Decrypt: naming
        // "opened but not UTF-8" would confirm the key was right, which is
        // an oracle an operator does not need and an attacker might.
        EnvelopeError::Malformed(_)
        | EnvelopeError::Decrypt
        | EnvelopeError::Base64
        | EnvelopeError::NotUtf8 => ConfigError::Decrypt {
            key: key.to_string(),
        },
        EnvelopeError::BadKey => ConfigError::BadIdentity,
        // Only `open_file` produces `Read`, and it intercepts the variant
        // before reaching this helper; if a future caller ever routes one
        // here, refuse to flatten it back into a decryption failure — that
        // is the very confusion the Read variant exists to prevent.
        EnvelopeError::Read(_) => ConfigError::Read {
            path: std::path::PathBuf::from(key),
            source: std::io::Error::other("sealed value could not be read"),
        },
        // `EnvelopeError` is `#[non_exhaustive]` in the workspace envelope (a
        // later variant must be able to reach this crate as a patch), so this
        // match cannot enumerate the enum and instead takes the same
        // value-free `Decrypt` the tamper/encoding arms take. Refusing to name
        // the cause is the conservative default for an error this crate did
        // not define — it can lose detail, never leak an oracle. A variant that
        // deserves its own mapping gets one when someone needs the distinction,
        // and this arm remains correct until then.
        //
        // The attribute is load-bearing: the crate is also built standalone,
        // against the PUBLISHED kirino-envelope 0.10.0, whose EnvelopeError
        // does NOT carry `#[non_exhaustive]` yet (that attribute landed in the
        // workspace after that release). Without the allow the packaging build
        // treats this arm as unreachable and `-D warnings` fails `cargo publish`.
        #[allow(unreachable_patterns)]
        _ => ConfigError::Decrypt {
            key: key.to_string(),
        },
    }
}

/// Encrypt `plaintext` to `recipient` and return the envelope.
///
/// Used by the operator tooling (`kirino-config`'s own test helpers and the
/// migration scripts) and by tests; a service never seals a value at runtime.
pub fn seal(plaintext: &str, recipient: &Recipient) -> Result<String, ConfigError> {
    kirino_envelope::seal_text(plaintext, recipient).map_err(|e| map_error("<seal>", e))
}

/// Decrypt one envelope. `key` names the value for the error message; neither
/// the ciphertext nor the plaintext appears in any error.
pub fn open(key: &str, raw: &str, identity: Option<&Identity>) -> Result<String, ConfigError> {
    // A version other than v1 is its own error before any key is needed, so
    // the message names the version rather than a missing identity.
    let trimmed = raw.trim();
    let unknown_version = |version: String| ConfigError::EnvelopeVersion {
        key: key.to_string(),
        version,
    };
    if let Some(rest) = trimmed.strip_prefix("kx:") {
        if !rest.starts_with("v1:") {
            return Err(unknown_version(format!(
                "kx:{}",
                rest.split(':').next().unwrap_or("")
            )));
        }
    }
    // The retired age prefix must fail loudly: `age:v1:…` does not start with
    // `kx:`, so without this it would read as plaintext and ship a ciphertext
    // as the value. An operator re-seals it rather than debugging that.
    if trimmed.starts_with("age:") {
        return Err(unknown_version(
            trimmed.split(':').take(2).collect::<Vec<_>>().join(":"),
        ));
    }
    let identity = identity.ok_or(ConfigError::MissingIdentity {
        hint: "the store's identity (explicit path, credentials directory, or its env name)",
    })?;
    kirino_envelope::open_text(trimmed, identity).map_err(|e| map_error(key, e))
}

/// Decrypt a whole file that is a seal (the `<service>.toml.kx` shape). The
/// caller decides when to use this — the store picks by extension, so a
/// deployment cannot accidentally half-encrypt a file.
pub fn open_file(
    path: &std::path::Path,
    identity: Option<&Identity>,
) -> Result<String, ConfigError> {
    let identity = identity.ok_or(ConfigError::MissingIdentity {
        hint: "the store's identity (the file itself is sealed)",
    })?;
    let bytes = kirino_envelope::open_file(path, identity).map_err(|e| match e {
        // A missing or unreadable file is a READ problem, not a decryption
        // one: the operator checks the path and its permissions, not the key.
        EnvelopeError::Read(source) => ConfigError::Read {
            path: path.to_path_buf(),
            source,
        },
        other => map_error(&path.display().to_string(), other),
    })?;
    String::from_utf8(bytes).map_err(|_| ConfigError::Decrypt {
        key: path.display().to_string(),
    })
}

/// Render an identity as its secret key text, wrapped so it cannot be printed
/// by accident. The operator tooling mints a key with this; a service never
/// calls it.
#[must_use]
pub fn identity_to_secret(identity: &Identity) -> crate::SecretValue {
    crate::SecretValue::new(identity.to_secret_text().expose().to_string())
}

/// Parse a secret key text into an identity.
pub(crate) fn parse_identity(text: &str) -> Result<Identity, ConfigError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::BadIdentity);
    }
    Identity::from_secret_text(trimmed).map_err(|_| ConfigError::BadIdentity)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> Identity {
        Identity::generate()
    }

    #[test]
    fn seals_and_opens_a_value() {
        let id = identity();
        let sealed = seal("hunter2", &Recipient::from_identity(&id)).expect("seal");
        assert!(sealed.starts_with(ENVELOPE_PREFIX));
        assert!(!sealed.contains("hunter2"));
        assert_eq!(open("k", &sealed, Some(&id)).expect("open"), "hunter2");
    }

    #[test]
    fn wrong_identity_fails_without_leaking() {
        // MUT:envelope-accepts-wrong-key — opening without checking the
        // recipient must be impossible; the error path must stay value-free:
        // this asserts the message names the key only.
        let id = identity();
        let other = identity();
        let sealed = seal("hunter2", &Recipient::from_identity(&id)).expect("seal");
        let err = open("providers.x.secret", &sealed, Some(&other)).expect_err("wrong key");
        let printed = err.to_string();
        assert!(printed.contains("providers.x.secret"), "{printed}");
        assert!(!printed.contains("hunter2"), "{printed}");
    }

    #[test]
    fn damaged_ciphertext_fails_closed() {
        let id = identity();
        let sealed = seal("hunter2", &Recipient::from_identity(&id)).expect("seal");
        let mut bytes = sealed.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let damaged = String::from_utf8(bytes).expect("utf8");
        assert!(open("k", &damaged, Some(&id)).is_err());
    }

    #[test]
    fn unknown_version_is_reported_as_such() {
        let err = open("k", "kx:v9:AAAA", None).expect_err("unknown version");
        match err {
            ConfigError::EnvelopeVersion { version, .. } => assert_eq!(version, "kx:v9"),
            other => panic!("expected EnvelopeVersion, got {other:?}"),
        }
    }

    #[test]
    fn sealed_value_without_identity_says_so() {
        let id = identity();
        let sealed = seal("hunter2", &Recipient::from_identity(&id)).expect("seal");
        match open("k", &sealed, None).expect_err("no identity") {
            ConfigError::MissingIdentity { .. } => {}
            other => panic!("expected MissingIdentity, got {other:?}"),
        }
    }

    #[test]
    fn plain_values_are_not_sealed() {
        assert!(!is_sealed("127.0.0.1:8080"));
        assert!(is_sealed("kx:v1:AAAA"));
    }

    #[test]
    fn identity_round_trip() {
        let id = identity();
        let text = identity_to_secret(&id);
        let parsed = parse_identity(text.expose()).expect("parse");
        assert_eq!(parsed.public(), id.public());
        assert!(matches!(
            parse_identity("   "),
            Err(ConfigError::BadIdentity)
        ));
        assert!(matches!(
            parse_identity("not-a-key"),
            Err(ConfigError::BadIdentity)
        ));
    }

    /// The retired `age:v1:` prefix is reported as an unknown version, not
    /// silently treated as plaintext — a leftover age value must fail loudly
    /// so an operator re-seals it rather than shipping a ciphertext as a value.
    #[test]
    fn a_retired_age_prefix_is_an_unknown_version_not_plaintext() {
        let err = open("k", "age:v1:AAAA", None).expect_err("retired prefix");
        assert!(
            matches!(err, ConfigError::EnvelopeVersion { .. }),
            "{err:?}"
        );
    }
}
