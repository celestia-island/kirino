//! The failure vocabulary. Every variant is a **stop-the-service** signal:
//! this crate has no "carry on with the default" path on purpose.

use std::path::PathBuf;

/// Where a resolved value came from. Reported per key so an operator can see
/// that a file edit actually took effect instead of guessing.
///
/// `#[non_exhaustive]` so that adding a source later (as 0.10.0 did with
/// [`Source::Absent`]) stays a patch release: consumers branch on `as_str()`
/// or carry a wildcard arm, and no exhaustive match downstream breaks. Read
/// the spelling with [`Source::as_str`]; do not match the variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Source {
    /// The explicit configuration file.
    File,
    /// A declared environment variable (boot roots only, after consolidation).
    Env,
    /// The schema's declared default.
    Default,
    /// Nothing supplies the key: no file entry, no environment variable, and
    /// no declared default. The caller's own `unwrap_or` fallback serves it.
    /// This is the shape worth seeing in a provenance table — a knob nobody
    /// configured and nothing defaults — so it is listed, not skipped.
    ///
    /// A required key reaches here only when the schema also declares no
    /// default for it; a `required()` key WITH a default resolves to
    /// [`Source::Default`] first (the default step runs before the required
    /// check), and a required key with neither fails the load outright.
    Absent,
}

impl Source {
    /// The stable spelling `/api/health` and log lines use.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Env => "env",
            Self::Default => "default",
            Self::Absent => "absent",
        }
    }
}

/// What one [`crate::ConfigStore::reload`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// The file's contents are unchanged (mtime and size match, or the
    /// content hash matches): the snapshot was not rebuilt.
    Unchanged,
    /// A new snapshot replaced the old one.
    Replaced {
        /// How many declared keys changed value.
        changed: usize,
    },
}

/// Why a load or a read failed. Every message is safe to log: no plaintext
/// value and no identity material appears in any of them.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The configuration file could not be read.
    #[error("cannot read configuration file {path}: {source}")]
    Read {
        /// The path that failed.
        path: PathBuf,
        /// The underlying I/O failure.
        #[source]
        source: std::io::Error,
    },
    /// The file is not valid TOML.
    #[error("configuration file {path} is not valid TOML: {message}")]
    Parse {
        /// The path that failed.
        path: PathBuf,
        /// The parser's own explanation (a location, never a value).
        message: String,
    },
    /// The file (or an environment value) names a key the schema does not
    /// declare. This is the typo guard: a misspelt key would otherwise be
    /// silently dropped and the service would run on a default.
    #[error("configuration key {key:?} is not declared by the schema (declared: {declared})")]
    UnknownKey {
        /// The offending key, dotted (e.g. `server.lisen`).
        key: String,
        /// The schema's declared keys, so the operator can see the intent.
        declared: String,
    },
    /// A declared key is marked required but nothing supplied it.
    #[error("required configuration key {key:?} is unset (looked in the file{env_clause})")]
    Missing {
        /// The key.
        key: String,
        /// The environment variable that was also consulted, if any.
        env_clause: String,
    },
    /// A value carried a sealed envelope but could not be opened.
    /// The message deliberately contains neither the ciphertext nor the
    /// plaintext.
    #[error(
        "value of {key:?} could not be decrypted (wrong identity, or the ciphertext is damaged)"
    )]
    Decrypt {
        /// The key whose value failed.
        key: String,
    },
    /// A value carried an envelope version this build does not implement.
    #[error("value of {key:?} carries unsupported envelope version {version:?}")]
    EnvelopeVersion {
        /// The key whose value failed.
        key: String,
        /// The version tag that was found.
        version: String,
    },
    /// No encryption identity could be discovered, but at least one value (or
    /// the whole file) is encrypted.
    #[error("configuration needs an encryption identity but none was found (set {hint})")]
    MissingIdentity {
        /// The knob to set.
        hint: &'static str,
    },
    /// The identity's text is not a valid secret key.
    #[error("the encryption identity is not a valid secret key")]
    BadIdentity,
    /// A schema declaration mixes the build-time and runtime vocabularies, or
    /// names an empty/malformed key.
    #[error("invalid schema declaration: {reason}")]
    Schema {
        /// What is wrong with the declaration.
        reason: String,
    },
    /// The store was asked for a secret key through the plain accessor, or an
    /// unknown key through any accessor.
    #[error("configuration key {key:?} is not declared by the schema")]
    NotDeclared {
        /// The key.
        key: String,
    },
    /// The key exists but was declared with the other kind, so the accessor
    /// the caller used is the wrong one. Distinct from [`Self::NotDeclared`]
    /// because "declared as a secret" is a very different fix from "declared
    /// at all".
    #[error("configuration key {key:?} is declared as a {declared:?} value, not {requested:?}")]
    WrongKind {
        /// The key.
        key: String,
        /// How the schema declared it.
        declared: crate::schema::Kind,
        /// What the caller asked for.
        requested: crate::schema::Kind,
    },
    /// An environment variable exists but its value is not valid UTF-8. Treated
    /// as an error rather than as "unset": silently falling through to a
    /// default would hide a broken deployment input.
    #[error("environment variable {name:?} is not valid UTF-8")]
    EnvNotUtf8 {
        /// The variable.
        name: String,
    },
    /// The background reload thread could not be started.
    #[error("could not start the configuration watcher thread: {source}")]
    WatcherSpawn {
        /// The thread creation failure.
        #[source]
        source: std::io::Error,
    },
    /// A reload failed; the PREVIOUS snapshot is kept and keeps serving, so a
    /// bad edit degrades to "the old values", never to a half-applied mix.
    #[error("reload failed, previous configuration kept: {source}")]
    Reload {
        /// The underlying failure.
        #[source]
        source: Box<ConfigError>,
    },
}

impl ConfigError {
    pub(crate) fn missing(key: &str, env: Option<&str>) -> Self {
        let env_clause = match env {
            Some(name) => format!(" and in {name}"),
            None => String::new(),
        };
        Self::Missing {
            key: key.to_string(),
            env_clause,
        }
    }
}
