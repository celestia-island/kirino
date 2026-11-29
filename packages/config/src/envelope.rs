//! The `age:v1:` value envelope.
//!
//! A value in the configuration file (or in a declared environment variable)
//! that starts with [`ENVELOPE_PREFIX`] is age ciphertext, base64-encoded, and
//! is decrypted with the store's identity before the service sees it. Anything
//! else is a plaintext value.
//!
//! The envelope carries its version so a future algorithm change is a new tag
//! rather than a silent reinterpretation: `age:v2:` would be added beside
//! `age:v1:` and both would decode, while an unknown version is a hard error.
//!
//! The wire shape is the age format itself (not a home-grown construction):
//! [`age::encrypt`] / [`age::decrypt`], which are the Rust reference
//! implementation of the format. The cross-platform constraint drove that
//! choice — the dependency tree is pure Rust, so Linux, macOS and Windows all
//! build the same code path.

use crate::error::ConfigError;

/// The prefix that marks a value as an age ciphertext.
pub const ENVELOPE_PREFIX: &str = "age:v1:";

/// The escape for a value that genuinely begins with [`ENVELOPE_PREFIX`].
///
/// Config values are credential material often enough that "the value happens
/// to start with `age:v1:`" cannot be a value we simply cannot express: writing
/// `plain:age:v1:…` stores the literal remainder. Without this, the only way to
/// carry such a value would be to encode it, which the service would then have
/// to know about.
pub const LITERAL_PREFIX: &str = "plain:";

/// Whether a raw configuration value is encrypted.
#[must_use]
pub fn is_sealed(raw: &str) -> bool {
    raw.trim_start().starts_with(ENVELOPE_PREFIX)
}

/// Encrypt `plaintext` to `identity`'s public key and return the envelope.
///
/// Used by the operator tooling (`kirino-config`'s own test helpers and the
/// migration scripts) and by tests; a service never seals a value at runtime.
pub fn seal(plaintext: &str, identity: &age::x25519::Identity) -> Result<String, ConfigError> {
    let recipient = identity.to_public();
    let sealed =
        age::encrypt(&recipient, plaintext.as_bytes()).map_err(|_| ConfigError::Decrypt {
            key: "<seal>".to_string(),
        })?;
    use base64::Engine as _;
    Ok(format!(
        "{ENVELOPE_PREFIX}{}",
        base64::engine::general_purpose::STANDARD.encode(sealed)
    ))
}

/// Decrypt one envelope. `key` names the value for the error message; neither
/// the ciphertext nor the plaintext appears in any error.
pub fn open(
    key: &str,
    raw: &str,
    identity: Option<&age::x25519::Identity>,
) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    let payload =
        trimmed
            .strip_prefix(ENVELOPE_PREFIX)
            .ok_or_else(|| ConfigError::EnvelopeVersion {
                key: key.to_string(),
                version: trimmed.split(':').take(2).collect::<Vec<_>>().join(":"),
            })?;
    let identity = identity.ok_or(ConfigError::MissingIdentity {
        hint: "the store's identity (explicit path, credentials directory, or its env name)",
    })?;
    use base64::Engine as _;
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .map_err(|_| ConfigError::Decrypt {
            key: key.to_string(),
        })?;
    let plaintext = age::decrypt(identity, &sealed).map_err(|_| ConfigError::Decrypt {
        key: key.to_string(),
    })?;
    String::from_utf8(plaintext).map_err(|_| ConfigError::Decrypt {
        key: key.to_string(),
    })
}

/// Decrypt a whole file that is age ciphertext (the `<service>.toml.age`
/// shape). The caller decides when to use this — the store picks by
/// extension, so a deployment cannot accidentally half-encrypt a file.
pub fn open_file(
    path: &std::path::Path,
    identity: Option<&age::x25519::Identity>,
) -> Result<String, ConfigError> {
    let bytes = std::fs::read(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let identity = identity.ok_or(ConfigError::MissingIdentity {
        hint: "the store's identity (the file itself is ciphertext)",
    })?;
    let plaintext = age::decrypt(identity, &bytes).map_err(|_| ConfigError::Decrypt {
        key: path.display().to_string(),
    })?;
    String::from_utf8(plaintext).map_err(|_| ConfigError::Decrypt {
        key: path.display().to_string(),
    })
}

/// Render an identity as its bech32 secret text, wrapped so it cannot be
/// printed by accident. The operator tooling mints a key with this; a service
/// never calls it.
#[must_use]
pub fn identity_to_secret(identity: &age::x25519::Identity) -> crate::SecretValue {
    use age::secrecy::ExposeSecret as _;
    crate::SecretValue::new(identity.to_string().expose_secret().to_string())
}

/// Parse a secret key text into an identity.
pub(crate) fn parse_identity(text: &str) -> Result<age::x25519::Identity, ConfigError> {
    use std::str::FromStr as _;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::BadIdentity);
    }
    age::x25519::Identity::from_str(trimmed).map_err(|_| ConfigError::BadIdentity)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> age::x25519::Identity {
        age::x25519::Identity::generate()
    }

    #[test]
    fn seals_and_opens_a_value() {
        let id = identity();
        let sealed = seal("hunter2", &id).expect("seal");
        assert!(sealed.starts_with(ENVELOPE_PREFIX));
        assert!(!sealed.contains("hunter2"));
        assert_eq!(open("k", &sealed, Some(&id)).expect("open"), "hunter2");
    }

    #[test]
    fn wrong_identity_fails_without_leaking() {
        // MUT:envelope-accepts-wrong-key (decrypting without checking the
        // recipient is impossible with age, but the error path must stay
        // value-free: this asserts the message names the key only).
        let id = identity();
        let other = identity();
        let sealed = seal("hunter2", &id).expect("seal");
        let err = open("providers.x.secret", &sealed, Some(&other)).expect_err("wrong key");
        let printed = err.to_string();
        assert!(printed.contains("providers.x.secret"), "{printed}");
        assert!(!printed.contains("hunter2"), "{printed}");
    }

    #[test]
    fn damaged_ciphertext_fails_closed() {
        let id = identity();
        let sealed = seal("hunter2", &id).expect("seal");
        let mut bytes = sealed.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let damaged = String::from_utf8(bytes).expect("utf8");
        assert!(open("k", &damaged, Some(&id)).is_err());
    }

    #[test]
    fn unknown_version_is_reported_as_such() {
        let err = open("k", "age:v9:AAAA", None).expect_err("unknown version");
        match err {
            ConfigError::EnvelopeVersion { version, .. } => assert_eq!(version, "age:v9"),
            other => panic!("expected EnvelopeVersion, got {other:?}"),
        }
    }

    #[test]
    fn sealed_value_without_identity_says_so() {
        let id = identity();
        let sealed = seal("hunter2", &id).expect("seal");
        match open("k", &sealed, None).expect_err("no identity") {
            ConfigError::MissingIdentity { .. } => {}
            other => panic!("expected MissingIdentity, got {other:?}"),
        }
    }

    #[test]
    fn plain_values_are_not_sealed() {
        assert!(!is_sealed("127.0.0.1:8080"));
        assert!(is_sealed("age:v1:AAAA"));
    }

    #[test]
    fn identity_round_trip() {
        let id = identity();
        let text = identity_to_secret(&id);
        let parsed = parse_identity(text.expose()).expect("parse");
        assert_eq!(parsed.to_public(), id.to_public());
        assert!(matches!(
            parse_identity("   "),
            Err(ConfigError::BadIdentity)
        ));
        assert!(matches!(
            parse_identity("not-a-key"),
            Err(ConfigError::BadIdentity)
        ));
    }
}
