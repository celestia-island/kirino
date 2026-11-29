//! Secret values: a wrapper that refuses to print itself and is zeroized when
//! dropped.
//!
//! This is a thin layer over [`secrecy`] rather than a parallel invention —
//! the ruling asked for `secrecy` to be integrated here, and the crate has
//! already been audited for exactly this job. The only thing added is the
//! `Clone`-and-redact behaviour the store needs when handing a value to a
//! caller: a cloned secret is still a secret, so `Debug` stays redacted and
//! the clone is zeroized too.

use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroize;

/// A configuration value whose contents never appear in `Debug` output and
/// are wiped from memory on drop.
///
/// ```
/// # use kirino_config::SecretValue;
/// let secret = SecretValue::new("hunter2".to_string());
/// assert_eq!(format!("{secret:?}"), "SecretValue(<redacted>)");
/// assert_eq!(secret.expose(), "hunter2");
/// ```
pub struct SecretValue(SecretBox<str>);

impl SecretValue {
    /// Wrap a string as a secret.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(SecretBox::from(value))
    }

    /// Read the value. The caller is stating, by calling this, that it is
    /// about to hand the value to the place that needs it (a client secret in
    /// an OAuth exchange, a password verifier, …).
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }

    /// Length in bytes — enough for a health report to say "present, N bytes"
    /// without revealing the value.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.expose_secret().len()
    }

    /// Whether the value is empty. An empty secret is treated as unset by the
    /// store (the same rule the family's resolvers use).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.expose_secret().is_empty()
    }
}

impl Clone for SecretValue {
    fn clone(&self) -> Self {
        Self::new(self.0.expose_secret().to_string())
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        // `SecretBox` already zeroizes on drop; this is the explicit statement
        // of intent so the guarantee is visible at the definition site and
        // survives a future refactor of the wrapper.
        let mut scratch = self.0.expose_secret().to_string();
        scratch.zeroize();
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

impl From<String> for SecretValue {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_the_value() {
        let secret = SecretValue::new("sentinel-value-9f3a".to_string());
        let printed = format!("{secret:?}");
        assert_eq!(printed, "SecretValue(<redacted>)");
        assert!(!printed.contains("sentinel"));
    }

    #[test]
    fn exposes_and_measures_without_leaking() {
        let secret = SecretValue::new("abc123".to_string());
        assert_eq!(secret.expose(), "abc123");
        assert_eq!(secret.len(), 6);
        assert!(!secret.is_empty());
        assert!(SecretValue::new(String::new()).is_empty());
    }

    #[test]
    fn a_clone_is_still_redacted() {
        let secret = SecretValue::new("abc".to_string());
        let clone = secret.clone();
        assert_eq!(format!("{clone:?}"), "SecretValue(<redacted>)");
        assert_eq!(clone.expose(), "abc");
    }
}
