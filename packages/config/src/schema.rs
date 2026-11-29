//! Key declarations — the one place a service writes down its configuration
//! budget.
//!
//! A [`Schema`] is what makes "the environment was actually brought under
//! control" a checkable statement rather than a claim: every runtime key the
//! service reads must appear here, and the `env` slot is the ONLY way an
//! environment variable may still reach it. After consolidation the `env` slot
//! holds boot roots exclusively, and [`Schema::validate`] enforces the prefix
//! split the ruling requires.

use crate::error::ConfigError;

/// Build-time environment prefixes. A configuration key must never be read
/// from one of these: build metadata lives on the build machine, not on the
/// deployment host, and conflating the two is how a CI variable ends up in a
/// service's runtime config.
pub const BUILD_ENV_PREFIXES: &[&str] = &["CI_", "BUILD_", "CARGO_", "RUSTUP_"];

/// Runtime environment prefixes: the family's service-side vocabulary. Boot
/// roots keep one of these; a value that is not a boot root belongs in the
/// file.
pub const RUNTIME_ENV_PREFIXES: &[&str] = &["CELESTIA_", "ERP_", "KIRINO_", "PLANA_", "HIKARI_"];

/// Whether a resolved value is a secret.
///
/// A secret is held as [`crate::SecretValue`] (redacted `Debug`, zeroized on
/// drop) and can only be read through the secret accessor, so it cannot be
/// accidentally `println!`-ed by a caller that did not ask for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A non-secret value.
    Plain,
    /// A credential (password, key, token, client secret).
    Secret,
}

/// One declared configuration key.
///
/// ```
/// # use kirino_config::KeySpec;
/// let listen = KeySpec::plain("server.listen").env("CELESTIA_LISTEN").required();
/// let secret = KeySpec::secret("providers.github.credentials.app_secret")
///     .env("GITHUB_APP_SECRET");
/// ```
#[derive(Debug, Clone)]
pub struct KeySpec {
    path: &'static str,
    kind: Kind,
    env: Option<&'static str>,
    default: Option<&'static str>,
    required: bool,
}

impl KeySpec {
    /// Declare a non-secret key.
    #[must_use]
    pub fn plain(path: &'static str) -> Self {
        Self {
            path,
            kind: Kind::Plain,
            env: None,
            default: None,
            required: false,
        }
    }

    /// Declare a secret key.
    #[must_use]
    pub fn secret(path: &'static str) -> Self {
        Self {
            path,
            kind: Kind::Secret,
            env: None,
            default: None,
            required: false,
        }
    }

    /// Allow this key to be supplied by a runtime environment variable.
    ///
    /// This is the boot-root escape hatch, not the normal path: after a
    /// service is consolidated only the A-class roots (DB DSN, the encryption
    /// identity, the listen address, the instance identity) keep it.
    #[must_use]
    pub fn env(mut self, name: &'static str) -> Self {
        self.env = Some(name);
        self
    }

    /// Supply a default when neither the file nor the environment does.
    ///
    /// A default is a decision, so it must be declared explicitly; the crate
    /// never invents one.
    #[must_use]
    pub fn default_value(mut self, value: &'static str) -> Self {
        self.default = Some(value);
        self
    }

    /// Mark the key required: nothing supplying it is an error.
    #[must_use]
    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }

    /// The dotted key path.
    #[must_use]
    pub fn path(&self) -> &'static str {
        self.path
    }

    /// Whether the value is a secret.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The environment variable this key may come from, if any.
    #[must_use]
    pub fn env_name(&self) -> Option<&'static str> {
        self.env
    }

    /// The declared default, if any.
    #[must_use]
    pub fn default_declared(&self) -> Option<&'static str> {
        self.default
    }

    /// Whether the key is required.
    #[must_use]
    pub fn is_required(&self) -> bool {
        self.required
    }
}

/// The complete set of keys one service may read.
#[derive(Debug, Clone, Default)]
pub struct Schema {
    keys: Vec<KeySpec>,
}

impl Schema {
    /// Build a schema from its declarations.
    #[must_use]
    pub fn new(keys: Vec<KeySpec>) -> Self {
        Self { keys }
    }

    /// The declared keys.
    #[must_use]
    pub fn keys(&self) -> &[KeySpec] {
        &self.keys
    }

    /// Find a declaration by path.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<&KeySpec> {
        self.keys.iter().find(|k| k.path == path)
    }

    /// Every declared path, for error messages.
    #[must_use]
    pub fn declared_paths(&self) -> String {
        let mut paths: Vec<&str> = self.keys.iter().map(|k| k.path).collect();
        paths.sort_unstable();
        paths.join(", ")
    }

    /// Reject declarations that break the ruling's vocabulary rules.
    ///
    /// The checks are mechanical on purpose: an empty path, a duplicated
    /// path, and a **build-time prefix in the runtime `env` slot** are all
    /// things a reviewer would otherwise have to notice by eye. A boot root
    /// outside the family namespace (`DATABASE_URL`, `JWT_SECRET`) is
    /// allowed — it is the prefix *split*, not a naming ceremony, that the
    /// ruling asks for.
    pub fn validate(&self) -> Result<(), ConfigError> {
        for (index, key) in self.keys.iter().enumerate() {
            if key.path.trim().is_empty() {
                return Err(ConfigError::Schema {
                    reason: "a key path is empty".to_string(),
                });
            }
            if key.path.split('.').any(str::is_empty) {
                return Err(ConfigError::Schema {
                    reason: format!("key path {:?} has an empty segment", key.path),
                });
            }
            if self.keys[..index]
                .iter()
                .any(|earlier| earlier.path == key.path)
            {
                return Err(ConfigError::Schema {
                    reason: format!("key path {:?} is declared twice", key.path),
                });
            }
            // A path may not be both a leaf and a section: TOML cannot express
            // `[a.b]` as a string and a table at once, so declaring `a.b` and
            // `a.b.c` makes one of them unreachable whichever way the file is
            // written. Refusing the schema beats letting the ambiguity surface
            // as a confusing load error later.
            if let Some(other) = self.keys.iter().find(|other| {
                other.path != key.path
                    && (other.path.starts_with(&format!("{}.", key.path))
                        || key.path.starts_with(&format!("{}.", other.path)))
            }) {
                return Err(ConfigError::Schema {
                    reason: format!(
                        "{:?} and {:?} cannot both be declared: one is a prefix of the other, so the file cannot hold both a value and a section at that path",
                        key.path, other.path
                    ),
                });
            }
            if let Some(env) = key.env {
                if BUILD_ENV_PREFIXES.iter().any(|p| env.starts_with(p)) {
                    return Err(ConfigError::Schema {
                        reason: format!(
                            "{:?} reads a build-time variable ({env}); build metadata never \
                             reaches a runtime configuration key",
                            key.path
                        ),
                    });
                }
                // A boot root without the family namespace is legal (the
                // database DSN and the JWT secret are exactly that), so this
                // is a notice, not a refusal: the hard line is the build-time
                // prefix above.
                if !RUNTIME_ENV_PREFIXES.iter().any(|p| env.starts_with(p)) {
                    tracing::debug!(
                        key = key.path,
                        env,
                        "declared environment key carries no family prefix (boot roots do not)"
                    );
                }
            }
        }
        Ok(())
    }
}
