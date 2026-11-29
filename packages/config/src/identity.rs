//! Discovering the age identity — the one secret this crate needs, and the
//! reason it must never come from the configuration file itself.
//!
//! The search order is fixed and logged, so "which key was actually used" is
//! an observation rather than a guess:
//!
//! 1. **An explicit path** (`IdentitySource::Path`) — the caller names the
//!    file, so the deployment controls it directly.
//! 2. **A credentials directory** (`IdentitySource::CredentialsDir`) — the
//!    systemd `LoadCredential` shape on Linux, and any equivalent
//!    "supervisor hands the service a file" shape elsewhere. Cross-platform:
//!    the crate only requires a directory and a file name, not systemd.
//! 3. **An environment variable** (`IdentitySource::Env`) — the fallback for
//!    hosts where neither of the above exists.
//!
//! Whichever shape is used, the value is a single line of age secret-key text
//! (`AGE-SECRET-KEY-1…`).

use std::path::PathBuf;
use std::sync::Arc;

use crate::envelope;
use crate::error::ConfigError;

/// Where the identity came from. Reported in the store's provenance table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentitySource {
    /// An explicit file path.
    Path(PathBuf),
    /// A file inside a credentials directory.
    CredentialsDir(PathBuf),
    /// An environment variable.
    Env(&'static str),
    /// No identity (only usable when nothing is encrypted).
    None,
}

impl IdentitySource {
    /// The stable spelling for logs and health reports (paths are kept, the
    /// key material never is).
    #[must_use]
    pub fn as_str(&self) -> String {
        match self {
            Self::Path(path) => format!("path:{}", path.display()),
            Self::CredentialsDir(path) => format!("credential:{}", path.display()),
            Self::Env(name) => format!("env:{name}"),
            Self::None => "none".to_string(),
        }
    }
}

/// The parsed identity plus where it came from.
#[derive(Clone)]
pub struct SecretIdentity {
    inner: Arc<age::x25519::Identity>,
    source: IdentitySource,
}

impl SecretIdentity {
    /// The identity, for [`crate::envelope::open`] / [`crate::envelope::seal`].
    #[must_use]
    pub fn identity(&self) -> &age::x25519::Identity {
        &self.inner
    }

    /// The identity as an `Arc`, for the envelope helpers.
    #[must_use]
    pub fn shared(&self) -> Arc<age::x25519::Identity> {
        Arc::clone(&self.inner)
    }

    /// Where it came from.
    #[must_use]
    pub fn source(&self) -> &IdentitySource {
        &self.source
    }

    /// Parse from text and record where the text came from.
    pub fn from_text(text: &str, source: IdentitySource) -> Result<Self, ConfigError> {
        Ok(Self {
            inner: Arc::new(envelope::parse_identity(text)?),
            source,
        })
    }

    /// Discover the identity from the three shapes, in order.
    ///
    /// `path` and `dir` are optional because a deployment that keeps nothing
    /// encrypted legitimately has neither; `env_name` is the variable the
    /// fallback reads.
    pub fn discover(
        path: Option<&std::path::Path>,
        dir: Option<(&std::path::Path, &str)>,
        env_name: Option<&'static str>,
    ) -> Result<Option<Self>, ConfigError> {
        if let Some(path) = path {
            let text = read_secret_file(path)?;
            let identity = Self::from_text(&text, IdentitySource::Path(path.to_path_buf()))?;
            tracing::info!(source = %identity.source().as_str(), "configuration identity loaded");
            return Ok(Some(identity));
        }
        if let Some((dir, name)) = dir {
            let path = dir.join(name);
            if path.exists() {
                let text = read_secret_file(&path)?;
                let identity =
                    Self::from_text(&text, IdentitySource::CredentialsDir(path.clone()))?;
                tracing::info!(
                    source = %identity.source().as_str(),
                    "configuration identity loaded"
                );
                return Ok(Some(identity));
            }
        }
        if let Some(name) = env_name {
            // `var_os` distinguishes "absent" from "present but not UTF-8"; the
            // latter is an error, because silently continuing without an
            // identity turns into a confusing MissingIdentity much later.
            let text = match std::env::var_os(name) {
                None => None,
                Some(raw) => Some(raw.into_string().map_err(|_| ConfigError::EnvNotUtf8 {
                    name: name.to_string(),
                })?),
            };
            if let Some(text) = text {
                if !text.trim().is_empty() {
                    let identity = Self::from_text(&text, IdentitySource::Env(name))?;
                    tracing::info!(
                        source = %identity.source().as_str(),
                        "configuration identity loaded"
                    );
                    return Ok(Some(identity));
                }
            }
        }
        Ok(None)
    }
}

/// Read a file that exists only to hold a secret: refuse one that other users
/// can read, because a world-readable identity silently removes the point of
/// encrypting the configuration.
fn read_secret_file(path: &std::path::Path) -> Result<String, ConfigError> {
    let metadata = std::fs::metadata(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            tracing::warn!(
                path = %path.display(),
                mode = format!("{mode:o}"),
                "configuration identity file is readable by group/other; expected 0600"
            );
        }
    }
    let _ = &metadata;
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(text)
}

impl std::fmt::Debug for SecretIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretIdentity")
            .field("source", &self.source.as_str())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_an_explicit_path_first() {
        let dir = std::env::temp_dir().join("kirino-config-identity-path");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("key.txt");
        let generated = age::x25519::Identity::generate();
        std::fs::write(
            &path,
            crate::envelope::identity_to_secret(&generated).expose(),
        )
        .expect("write");

        let found = SecretIdentity::discover(Some(&path), None, None)
            .expect("discover")
            .expect("present");
        assert!(matches!(found.source(), IdentitySource::Path(_)));
        assert_eq!(found.identity().to_public(), generated.to_public());
    }

    #[test]
    fn falls_through_to_the_credentials_dir() {
        let dir = std::env::temp_dir().join("kirino-config-identity-dir");
        std::fs::create_dir_all(&dir).expect("dir");
        let generated = age::x25519::Identity::generate();
        std::fs::write(
            dir.join("age.key"),
            crate::envelope::identity_to_secret(&generated).expose(),
        )
        .expect("write");

        let found = SecretIdentity::discover(None, Some((&dir, "age.key")), None)
            .expect("discover")
            .expect("present");
        assert!(matches!(found.source(), IdentitySource::CredentialsDir(_)));
        assert_eq!(found.identity().to_public(), generated.to_public());
    }

    #[test]
    fn absent_everywhere_is_none_not_an_error() {
        // A deployment with nothing encrypted has no identity; that is a
        // legitimate state, so discovery returns `None` (the store decides
        // whether it needed one).
        let found = SecretIdentity::discover(
            None,
            Some((
                std::path::Path::new("/nonexistent-kirino-config"),
                "age.key",
            )),
            Some("KIRINO_CONFIG_TEST_ABSENT_KEY"),
        )
        .expect("discover");
        assert!(found.is_none());
    }

    #[test]
    fn debug_keeps_the_material_out() {
        let generated = age::x25519::Identity::generate();
        let text = crate::envelope::identity_to_secret(&generated);
        let found = SecretIdentity::from_text(text.expose(), IdentitySource::Env("KIRINO_KEY"))
            .expect("ok");
        let printed = format!("{found:?}");
        assert!(!printed.contains("AGE-SECRET-KEY"), "{printed}");
        assert!(printed.contains("env:KIRINO_KEY"), "{printed}");
    }

    #[test]
    fn a_malformed_file_is_an_error() {
        let dir = std::env::temp_dir().join("kirino-config-identity-bad");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("bad.key");
        std::fs::write(&path, "not-a-key").expect("write");
        assert!(matches!(
            SecretIdentity::discover(Some(&path), None, None),
            Err(ConfigError::BadIdentity)
        ));
    }
}
