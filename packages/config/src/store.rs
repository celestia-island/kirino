//! The store: load once, read many, reload atomically.
//!
//! A service holds one [`ConfigStore`]. Every read goes through an
//! `Arc`-swapped snapshot, so a reload never blocks a reader and never exposes
//! a half-applied mixture: either the whole new file parsed and decrypted, or
//! the previous snapshot keeps serving.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::envelope;
use crate::error::{ConfigError, ReloadOutcome, Source};
use crate::identity::{IdentitySource, SecretIdentity};
use crate::schema::{Kind, Schema};
use crate::secret::SecretValue;
use crate::watch::{WatchOptions, Watcher};

/// One resolved value.
#[derive(Clone)]
enum Loaded {
    Plain(String),
    Secret(SecretValue),
}

impl Loaded {
    fn as_plain(&self) -> Option<&str> {
        match self {
            Self::Plain(value) => Some(value),
            Self::Secret(_) => None,
        }
    }

    fn as_secret(&self) -> Option<&SecretValue> {
        match self {
            Self::Plain(_) => None,
            Self::Secret(value) => Some(value),
        }
    }
}

/// An immutable resolved configuration.
struct Snapshot {
    values: HashMap<&'static str, Loaded>,
    sources: HashMap<&'static str, Source>,
}

/// How the store is built. Fields are private; [`ConfigStore::builder`] is the
/// only door, so a deployment cannot forget the schema (which would defeat the
/// unknown-key guard).
pub struct ConfigStoreBuilder {
    schema: Option<Schema>,
    file: Option<PathBuf>,
    file_env: Option<&'static str>,
    credentials_dir: Option<PathBuf>,
    identity_path: Option<PathBuf>,
    identity_credentials: Option<(&'static str, Option<PathBuf>)>,
    identity_env: Option<&'static str>,
}

impl ConfigStoreBuilder {
    /// The service's key declarations.
    #[must_use]
    pub fn schema(mut self, schema: Schema) -> Self {
        self.schema = Some(schema);
        self
    }

    /// The explicit configuration file.
    #[must_use]
    pub fn file(mut self, path: impl Into<PathBuf>) -> Self {
        self.file = Some(path.into());
        self
    }

    /// Read the configuration file's path from this environment variable — the
    /// A-class boot root shape (`CELESTIA_CONFIG=/etc/celestia/svc.toml`).
    #[must_use]
    pub fn file_from_env(mut self, name: &'static str) -> Self {
        self.file_env = Some(name);
        self
    }

    /// Also look for the identity inside this credentials directory.
    #[must_use]
    pub fn credentials_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.credentials_dir = Some(dir.into());
        self
    }

    /// The identity file, explicitly.
    #[must_use]
    pub fn identity_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.identity_path = Some(path.into());
        self
    }

    /// The identity's file name inside the credentials directory (and,
    /// optionally, an override directory).
    #[must_use]
    pub fn identity_credential(mut self, name: &'static str) -> Self {
        let dir = self.credentials_dir.clone();
        self.identity_credentials = Some((name, dir));
        self
    }

    /// The identity's environment variable (the fallback shape).
    #[must_use]
    pub fn identity_from_env(mut self, name: &'static str) -> Self {
        self.identity_env = Some(name);
        self
    }

    /// Resolve everything and build the store.
    pub fn load(self) -> Result<ConfigStore, ConfigError> {
        let schema = self.schema.ok_or_else(|| ConfigError::Schema {
            reason: "no schema was declared (the store cannot guard unknown keys without one)"
                .to_string(),
        })?;
        schema.validate()?;

        let file = match (self.file.clone(), self.file_env) {
            (Some(path), _) => Some(path),
            // The path variable gets the same treatment as every other
            // environment read: "present but not UTF-8" is an error, not a
            // silent fall-through to "no file".
            (None, Some(name)) => read_env(name)?
                .map(PathBuf::from)
                .filter(|p| !p.as_os_str().is_empty()),
            (None, None) => None,
        };

        let credential = match (&self.identity_credentials, &self.credentials_dir) {
            (Some((name, override_dir)), dir) => {
                let dir = override_dir.clone().or_else(|| dir.clone());
                dir.map(|dir| (dir, *name))
            }
            _ => None,
        };

        let identity = SecretIdentity::discover(
            self.identity_path.as_deref(),
            credential
                .as_ref()
                .map(|(dir, name)| (dir.as_path(), *name)),
            self.identity_env,
        )?;

        let snapshot = Arc::new(Snapshot::resolve(
            &schema,
            file.as_deref(),
            identity.as_ref(),
        )?);

        // A deployment that names its file through an env variable and then
        // leaves that variable unset resolves every key from its env, else
        // its default, else nothing (Absent) — with no file, and until now,
        // no word either. That is the shape a rollout
        // drifts into when it forgets to carry the file (scepter-demo ran
        // eight hours on 2026-12-01 with its chat log and catalog source
        // silently off). A caller that never named a file at all (tests,
        // `.file(&path)` only) is not this case and stays at info.
        //
        // Every current consumer calls `load()` before it installs its own
        // tracing subscriber, so a plain `warn!` here would be dropped on
        // the floor exactly where it is needed. Hence the fallback: with no
        // subscriber set, the same line goes to stderr, which every process
        // and every supervisor (malkuth's pod forwarder included) does carry.
        let file_display = file
            .as_ref()
            .map_or_else(|| "<none>".to_string(), |p| p.display().to_string());
        let identity_source = identity
            .as_ref()
            .map_or_else(|| "none".to_string(), |id| id.source().as_str());
        match startup_notice(file.as_deref(), self.file_env) {
            Some(notice) => {
                if notice_sink() == NoticeSink::Tracing {
                    tracing::warn!(
                        keys = schema.keys().len(),
                        env = self.file_env.unwrap_or_default(),
                        identity = identity_source,
                        "{notice}"
                    );
                } else {
                    eprintln!("{notice}");
                }
            }
            None => tracing::info!(
                keys = schema.keys().len(),
                file = file_display,
                identity = identity_source,
                "configuration loaded"
            ),
        }

        Ok(ConfigStore {
            schema,
            file,
            identity,
            snapshot: RwLock::new(snapshot),
            last_seen: RwLock::new(None),
        })
    }
}

/// Where a startup notice goes. With a tracing dispatcher installed the
/// notice is a `warn!` event like any other; without one it would be dropped
/// on the floor — and every current consumer calls `load()` before it
/// installs its subscriber — so it goes to stderr instead, which every process
/// and every supervisor (malkuth's pod forwarder included) does carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoticeSink {
    Tracing,
    Stderr,
}

fn notice_sink() -> NoticeSink {
    if tracing::dispatcher::has_been_set() {
        NoticeSink::Tracing
    } else {
        NoticeSink::Stderr
    }
}

/// The line to emit at startup when a load landed in the silent-degradation
/// shape: the builder named its file through an env variable, and that
/// variable was left unset. `None` for any other shape — a file was read, or
/// the caller never named one (tests, `.file(&path)` only). Pure, so the
/// rule and the wording are testable without a tracing capture.
///
/// The wording says "is not set" on purpose: a variable that IS set but
/// names a path that does not exist is the other shape entirely — the store
/// refuses to read it (`ConfigError::Read`; every service in the family then
/// exits `EX_CONFIG` on its own, which is the caller's call, not this
/// crate's).
#[must_use]
fn startup_notice(file: Option<&Path>, file_env: Option<&str>) -> Option<String> {
    let env_name = file_env?;
    if file.is_some() {
        return None;
    }
    Some(format!(
        "no configuration file: {env_name} is not set, so every key resolves from \
         its own declared environment variable (if the key has one), else its \
         built-in default, else nothing — a key with neither is simply absent and \
         reads whatever the caller falls back to \
         (set {env_name}=/path/to/the-file.toml to supply values)"
    ))
}

impl Snapshot {
    fn resolve(
        schema: &Schema,
        file: Option<&Path>,
        identity: Option<&SecretIdentity>,
    ) -> Result<Self, ConfigError> {
        let table = match file {
            Some(path) => Some(read_table(path, identity)?),
            None => None,
        };

        // Unknown-key guard: everything the file carries must be declared.
        if let Some(table) = &table {
            let mut unknown = Vec::new();
            collect_unknown(table, "", schema, &mut unknown);
            if let Some(key) = unknown.into_iter().next() {
                return Err(ConfigError::UnknownKey {
                    key,
                    declared: schema.declared_paths(),
                });
            }
        }

        let identity_ref = identity.map(SecretIdentity::shared);
        let mut values = HashMap::with_capacity(schema.keys().len());
        let mut sources = HashMap::with_capacity(schema.keys().len());

        for spec in schema.keys() {
            // 1. the file
            if let Some(table) = &table {
                if let Some(raw) = lookup(table, spec.path()) {
                    let value =
                        resolve_raw(spec.path(), raw, identity_ref.as_deref(), spec.kind())?;
                    values.insert(spec.path(), value);
                    sources.insert(spec.path(), Source::File);
                    continue;
                }
            }
            // 2. the declared environment variable. A variable that is
            // present but not UTF-8 is an ERROR, not "unset": falling through
            // to a default would hide a broken deployment input.
            if let Some(name) = spec.env_name() {
                if let Some(raw) = read_env(name)? {
                    if !raw.trim().is_empty() {
                        let value =
                            resolve_raw(spec.path(), &raw, identity_ref.as_deref(), spec.kind())?;
                        values.insert(spec.path(), value);
                        sources.insert(spec.path(), Source::Env);
                        continue;
                    }
                }
            }
            // 3. the declared default
            if let Some(default) = spec.default_declared() {
                let value = match spec.kind() {
                    Kind::Plain => Loaded::Plain(default.to_string()),
                    Kind::Secret => Loaded::Secret(SecretValue::new(default.to_string())),
                };
                values.insert(spec.path(), value);
                sources.insert(spec.path(), Source::Default);
                continue;
            }
            // 4. nothing → an error if required, otherwise absent
            if spec.is_required() {
                return Err(ConfigError::missing(spec.path(), spec.env_name()));
            }
        }

        Ok(Self { values, sources })
    }
}

/// Read an environment variable, distinguishing "absent" from "present but
/// not UTF-8". The latter is an error: treating it as absent would let a
/// broken deployment input fall through to a declared default.
fn read_env(name: &str) -> Result<Option<String>, ConfigError> {
    match std::env::var_os(name) {
        None => Ok(None),
        Some(raw) => raw
            .into_string()
            .map(Some)
            .map_err(|_| ConfigError::EnvNotUtf8 {
                name: name.to_string(),
            }),
    }
}

fn read_table(path: &Path, identity: Option<&SecretIdentity>) -> Result<toml::Value, ConfigError> {
    let encrypted_file = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("kx"));
    let text = if encrypted_file {
        envelope::open_file(path, identity.map(SecretIdentity::shared).as_deref())?
    } else {
        std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?
    };
    text.parse::<toml::Value>()
        .map_err(|error| ConfigError::Parse {
            path: path.to_path_buf(),
            // The parser's message carries a line/column, never a value.
            message: error.message().to_string(),
        })
}

fn resolve_raw(
    key: &str,
    raw: &str,
    identity: Option<&envelope::Identity>,
    kind: Kind,
) -> Result<Loaded, ConfigError> {
    // Trim once, up front, so both the escape check and the envelope check see
    // the same string: indented values must not mean different things to the
    // two of them.
    let raw = raw.trim();
    let value = if let Some(literal) = raw.strip_prefix(envelope::LITERAL_PREFIX) {
        // The documented escape: a value that genuinely begins with the
        // envelope prefix is written `plain:kx:v1:…` and taken literally.
        // The RETIRED age prefix is refused here too: without this the
        // escape would hand back an `age:v1:…` ciphertext as if it were the
        // value (review caught exactly that — the guard in `open` never ran
        // because the escape branch comes first).
        if literal.trim_start().starts_with("age:") {
            return Err(ConfigError::EnvelopeVersion {
                key: key.to_string(),
                version: literal
                    .trim_start()
                    .split(':')
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(":"),
            });
        }
        literal.to_string()
    } else if envelope::is_sealed(raw) {
        envelope::open(key, raw, identity)?
    } else {
        raw.to_string()
    };
    Ok(match kind {
        Kind::Plain => Loaded::Plain(value),
        Kind::Secret => Loaded::Secret(SecretValue::new(value)),
    })
}

/// Walk the table and collect any leaf whose dotted path is not declared.
fn collect_unknown(table: &toml::Value, prefix: &str, schema: &Schema, unknown: &mut Vec<String>) {
    if let Some(map) = table.as_table() {
        // An empty table is only legitimate when it is a real SECTION — a
        // prefix of some declared key (`[session]`, `[auth.relay]`). A
        // deployment leaves one behind while moving values out, so refusing
        // those is a false positive.
        //
        // It is NOT legitimate when the header prefixes no declared key:
        // `[auth.relay.cliennt_id]` with no value beneath is a misspelt SCALAR
        // written as a section, and accepting it would silently drop the
        // setting. Requiring "prefix of a declared key" keeps the false
        // positive fixed without opening that hole.
        if map.is_empty() {
            if prefix.is_empty() {
                return;
            }
            // A declared path is never a section. Writing it as an empty table
            // means "the value was meant to go here", and the load must refuse
            // rather than silently leave the key absent. `Schema::validate`
            // already rejects a path that is both a leaf and a prefix of
            // another, so an overlapping declaration cannot defeat this.
            if schema.get(prefix).is_some() {
                unknown.push(prefix.to_string());
                return;
            }
            // Otherwise an empty table is fine when it is a real section.
            let section_prefix = format!("{prefix}.");
            if schema
                .keys()
                .iter()
                .any(|spec| spec.path().starts_with(&section_prefix))
            {
                return;
            }
            unknown.push(prefix.to_string());
            return;
        }
        for (key, value) in map {
            let path = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            collect_unknown(value, &path, schema, unknown);
        }
        return;
    }
    if !prefix.is_empty() && schema.get(prefix).is_none() {
        unknown.push(prefix.to_string());
    }
}

/// Read one declared key out of the table, returning the raw (still possibly
/// sealed) string.
fn lookup<'a>(table: &'a toml::Value, path: &str) -> Option<&'a str> {
    let mut cursor = table;
    for segment in path.split('.') {
        cursor = cursor.get(segment)?;
    }
    cursor.as_str()
}

/// The store a service holds.
pub struct ConfigStore {
    schema: Schema,
    file: Option<PathBuf>,
    identity: Option<SecretIdentity>,
    snapshot: RwLock<Arc<Snapshot>>,
    last_seen: RwLock<Option<FileStamp>>,
}

/// A cheap change detector: size + mtime. Content is compared only when both
/// move, so a touch without an edit does not rebuild the snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
}

impl FileStamp {
    fn of(path: &Path) -> Option<Self> {
        let metadata = std::fs::metadata(path).ok()?;
        Some(Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
        })
    }
}

impl std::fmt::Debug for ConfigStore {
    /// Prints the shape (key count, file, identity source) and never a value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigStore")
            .field("keys", &self.schema.keys().len())
            .field(
                "file",
                &self
                    .file
                    .as_ref()
                    .map_or_else(|| "<none>".to_string(), |p| p.display().to_string()),
            )
            .field(
                "identity",
                &self
                    .identity
                    .as_ref()
                    .map_or_else(|| "none".to_string(), |id| id.source().as_str()),
            )
            .finish_non_exhaustive()
    }
}

impl ConfigStore {
    /// Start a store.
    #[must_use]
    pub fn builder() -> ConfigStoreBuilder {
        ConfigStoreBuilder {
            schema: None,
            file: None,
            file_env: None,
            credentials_dir: None,
            identity_path: None,
            identity_credentials: None,
            identity_env: None,
        }
    }

    /// The schema this store enforces.
    #[must_use]
    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    /// The file being watched, if any.
    #[must_use]
    pub fn file(&self) -> Option<&Path> {
        self.file.as_deref()
    }

    /// Where the encryption identity came from.
    #[must_use]
    pub fn identity_source(&self) -> Option<&IdentitySource> {
        self.identity.as_ref().map(SecretIdentity::source)
    }

    /// The current snapshot.
    ///
    /// A poisoned lock means some thread panicked while holding it — but the
    /// snapshot is only ever replaced wholesale, never mutated in place, so
    /// the value behind the poison is still a consistent configuration.
    /// Recovering it (and saying so loudly) is the fail-closed behaviour:
    /// returning `None` from every read would report "key absent" for a key
    /// that is present, and leave the service running on silence.
    fn snapshot(&self) -> Arc<Snapshot> {
        match self.snapshot.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => {
                tracing::error!(
                    "configuration snapshot lock was poisoned; serving the last consistent snapshot"
                );
                Arc::clone(&poisoned.into_inner())
            }
        }
    }

    /// A non-secret value.
    #[must_use]
    pub fn plain(&self, path: &str) -> Option<String> {
        let snapshot = self.snapshot();
        snapshot
            .values
            .get(path)
            .and_then(Loaded::as_plain)
            .map(str::to_string)
    }

    /// A non-secret value, or an error naming the key.
    pub fn require_plain(&self, path: &str) -> Result<String, ConfigError> {
        let spec = self
            .schema
            .get(path)
            .ok_or_else(|| ConfigError::NotDeclared {
                key: path.to_string(),
            })?;
        if spec.kind() != Kind::Plain {
            return Err(ConfigError::WrongKind {
                key: path.to_string(),
                declared: spec.kind(),
                requested: Kind::Plain,
            });
        }
        self.plain(path).ok_or_else(|| ConfigError::NotDeclared {
            key: path.to_string(),
        })
    }

    /// A secret value (redacted `Debug`, zeroized on drop).
    #[must_use]
    pub fn secret(&self, path: &str) -> Option<SecretValue> {
        let snapshot = self.snapshot();
        snapshot
            .values
            .get(path)
            .and_then(Loaded::as_secret)
            .cloned()
    }

    /// A secret value, or an error naming the key.
    pub fn require_secret(&self, path: &str) -> Result<SecretValue, ConfigError> {
        let spec = self
            .schema
            .get(path)
            .ok_or_else(|| ConfigError::NotDeclared {
                key: path.to_string(),
            })?;
        if spec.kind() != Kind::Secret {
            return Err(ConfigError::WrongKind {
                key: path.to_string(),
                declared: spec.kind(),
                requested: Kind::Secret,
            });
        }
        self.secret(path).ok_or_else(|| ConfigError::NotDeclared {
            key: path.to_string(),
        })
    }

    /// Where one key's value came from.
    #[must_use]
    pub fn source(&self, path: &str) -> Option<Source> {
        self.snapshot().sources.get(path).copied()
    }

    /// The provenance table a `/api/health` endpoint can publish: key, kind,
    /// source — never a value. Every declared key appears exactly once. A key
    /// the file, the environment and the schema's default all leave unset is
    /// reported as [`Source::Absent`] rather than skipped: that is the knob
    /// nobody configured, which is precisely what an operator reading the
    /// table after a rollout needs to see.
    #[must_use]
    pub fn provenance(&self) -> Vec<(&'static str, Kind, Source)> {
        let guard = self.snapshot();
        self.schema
            .keys()
            .iter()
            .map(|spec| {
                let source = guard
                    .sources
                    .get(spec.path())
                    .copied()
                    .unwrap_or(Source::Absent);
                (spec.path(), spec.kind(), source)
            })
            .collect()
    }

    /// The declared keys still served by the environment. This is the number
    /// the consolidation budget is measured in: after a service is migrated it
    /// must equal the A-class boot roots, nothing more.
    #[must_use]
    pub fn env_backed_keys(&self) -> Vec<&'static str> {
        self.provenance()
            .into_iter()
            .filter(|(_, _, source)| *source == Source::Env)
            .map(|(path, _, _)| path)
            .collect()
    }

    /// Re-read, re-decrypt and swap the snapshot.
    ///
    /// On any failure the previous snapshot keeps serving and the error is
    /// returned: a bad edit degrades to "the old values", never to a partial
    /// application.
    pub fn reload(&self) -> Result<ReloadOutcome, ConfigError> {
        let Some(path) = self.file.as_deref() else {
            return Ok(ReloadOutcome::Unchanged);
        };
        let stamp = FileStamp::of(path);
        if stamp.is_some() && stamp == *self.last_seen.read().unwrap_or_else(|e| e.into_inner()) {
            return Ok(ReloadOutcome::Unchanged);
        }
        let fresh = Snapshot::resolve(&self.schema, Some(path), self.identity.as_ref()).map_err(
            |source| ConfigError::Reload {
                source: Box::new(source),
            },
        )?;
        let changed = {
            let Ok(mut guard) = self.snapshot.write() else {
                return Err(ConfigError::Reload {
                    source: Box::new(ConfigError::Schema {
                        reason: "snapshot lock poisoned".to_string(),
                    }),
                });
            };
            let previous = std::mem::replace(&mut *guard, Arc::new(fresh));
            count_changes(&previous, &guard)
        };
        match self.last_seen.write() {
            Ok(mut seen) => *seen = stamp,
            Err(_) => tracing::warn!(
                "configuration change stamp lock was poisoned; every reload will rebuild the \
                 snapshot until the process restarts"
            ),
        }
        tracing::info!(changed, file = %path.display(), "configuration reloaded");
        Ok(ReloadOutcome::Replaced { changed })
    }

    /// Poll the file in the background and reload on change.
    ///
    /// The returned [`Watcher`] stops the poller when dropped. Downstream
    /// services therefore get hot reload by holding the guard; they never
    /// write a filesystem watcher themselves (the ruling puts reloading on
    /// this crate).
    /// # Errors
    ///
    /// [`ConfigError::WatcherSpawn`] when the thread could not be created — a
    /// silent no-op watcher would leave the service believing it had hot
    /// reload.
    pub fn watch(self: &Arc<Self>, options: WatchOptions) -> Result<Watcher, ConfigError> {
        Watcher::spawn(Arc::clone(self), options)
    }
}

fn count_changes(previous: &Snapshot, current: &Snapshot) -> usize {
    let mut changed = 0;
    for (key, value) in &current.values {
        match (previous.values.get(key), value) {
            (None, _) => changed += 1,
            (Some(Loaded::Plain(old)), Loaded::Plain(new)) if old != new => changed += 1,
            (Some(Loaded::Secret(old)), Loaded::Secret(new)) if old.expose() != new.expose() => {
                changed += 1;
            }
            _ => {}
        }
    }
    for key in previous.values.keys() {
        if !current.values.contains_key(key) {
            changed += 1;
        }
    }
    changed
}

#[cfg(test)]
mod startup_notice_tests {
    use super::startup_notice;
    use std::path::Path;

    /// The shape a rollout drifts into: the variable was named, never set.
    #[test]
    fn a_named_but_unset_file_env_announces_itself() {
        let notice = startup_notice(None, Some("SCEPTER_CONFIG")).expect("a notice");
        assert!(notice.starts_with("no configuration file:"), "{notice}");
        assert!(
            notice.contains("SCEPTER_CONFIG is not set"),
            "must name the variable and say it is unset: {notice}"
        );
        // The ORDER is the contract — it is `Snapshot::resolve`'s order — and
        // pinning the ordered phrase is what refuses the old claim: "every key
        // is on its built-in default" has no env clause, so it cannot match.
        // (Review: a bare `contains("built-in default")` was satisfied by the
        // old wording too, leaving only a blacklist to catch it.)
        assert!(
            notice.contains(
                "its own declared environment variable (if the key has one), else its \
                 built-in default, else nothing"
            ),
            "must state the resolution order: environment variable, default, absent: {notice}"
        );
        // For a key with no default "every key is on its built-in default" was
        // false — its real source is Absent (the caller's unwrap_or), the exact
        // 2026-12-01 shape where scepter-demo ran eight hours on caller
        // fallbacks while the notice called them defaults. `absent` is the
        // public spelling `Source::Absent::as_str()` and `provenance()` both emit.
        assert!(
            notice.contains("simply absent and reads whatever the caller falls back to"),
            "must say an absent key reads the caller's fallback: {notice}"
        );
        assert!(
            !notice.contains("every key is on its built-in default"),
            "must not claim every key is on its default: {notice}"
        );
        assert!(
            notice.contains("SCEPTER_CONFIG="),
            "must show how to fix it: {notice}"
        );
    }

    /// A file that was read is the ordinary load — no notice.
    #[test]
    fn a_read_file_is_silent() {
        assert_eq!(
            startup_notice(Some(Path::new("/etc/x.toml")), Some("SCEPTER_CONFIG")),
            None
        );
    }

    /// A caller that never named a file at all (`.file(&path)` only, or a
    /// bare schema) is not the deployment shape and must not be warned about.
    #[test]
    fn an_unnamed_file_env_is_silent() {
        assert_eq!(startup_notice(None, None), None);
    }

    // Both legs of `notice_sink()` are proven end-to-end in `tests/law.rs`,
    // each in its own subprocess. `has_been_set()` reads a PROCESS-wide flag
    // that any scoped `with_default` sets for every thread, so a unit test
    // asserting "no subscriber" in this process would be flaky by
    // construction — and a recording subscriber here would prove nothing
    // about `load()`, which it would not drive.
}

#[cfg(test)]
mod provenance_tests {
    use super::{ConfigStore, Kind, Source};

    fn schema() -> crate::Schema {
        crate::Schema::new(vec![
            crate::KeySpec::plain("a.from_file"),
            crate::KeySpec::plain("a.with_default").default_value("d"),
            crate::KeySpec::plain("a.absent"),
            crate::KeySpec::secret("s.absent_secret"),
        ])
    }

    /// Every declared key appears exactly once, in schema order, and a key
    /// nothing supplies is reported as Absent rather than skipped — the
    /// unconfigured knob is the one an operator needs to see.
    #[test]
    fn every_declared_key_is_listed_and_unsupplied_ones_read_absent() {
        let dir = std::env::temp_dir().join(format!("kirino-provenance-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let file = dir.join("p.toml");
        std::fs::write(&file, "[a]\nfrom_file = \"x\"\n").expect("write");
        let store = ConfigStore::builder()
            .schema(schema())
            .file(&file)
            .load()
            .expect("load");
        let by_key = store.provenance();
        assert_eq!(by_key.len(), 4, "one row per declared key: {by_key:?}");
        assert_eq!(by_key[0], ("a.from_file", Kind::Plain, Source::File));
        assert_eq!(by_key[1], ("a.with_default", Kind::Plain, Source::Default));
        assert_eq!(by_key[2], ("a.absent", Kind::Plain, Source::Absent));
        assert_eq!(by_key[3], ("s.absent_secret", Kind::Secret, Source::Absent));
    }

    /// The stable spelling `/api/health` publishes.
    #[test]
    fn absent_reads_absent() {
        assert_eq!(Source::Absent.as_str(), "absent");
    }
}
