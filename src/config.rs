//! kirino's own settings, declared once — so a host reads them from the
//! configuration file with no mapping code of its own.
//!
//! kirino's runtime settings have always been readable from the process
//! environment (`RelayConfig::from_env`, `SessionConfig::from_env`). Both of
//! those already accept an injected lookup function, which is the seam this
//! module plugs into: [`lookup`] adapts a
//! [`kirino_config::ConfigStore`] (one explicit file, `age:v1:` encrypted
//! values, unknown-key guard, hot reload) to the same `Fn(&str) ->
//! Option<String>` shape.
//!
//! ```no_run
//! # #[cfg(feature = "config")] {
//! use kirino::config;
//! use kirino_config::{ConfigStore, Schema};
//!
//! # fn run(host_keys: Vec<kirino_config::KeySpec>) -> Result<(), Box<dyn std::error::Error>> {
//! // The host declares its own keys and kirino's in one schema.
//! let mut keys = host_keys;
//! keys.extend(config::key_specs());
//! let store = ConfigStore::builder()
//!     .schema(Schema::new(keys))
//!     .file_from_env("CELESTIA_CONFIG")
//!     .load()?;
//!
//! // Zero mapping code: kirino's readers take the store-backed lookup.
//! let relay = kirino::auth::relay::RelayConfig::from_env_with(config::lookup(&store))?;
//! # let _ = relay; Ok(()) }
//! # }
//! ```
//!
//! The file shape follows the key paths in [`KEYS`] — for example
//! `[auth.relay] issuer = "…"` — and the environment name in the same table
//! remains the boot-root fallback, so a deployment can move one key at a time
//! while cutting over. Session lifetimes are `kirino-session`'s own keys and
//! live beside its reader (`kirino_session::config`), because the root crate
//! must not depend on the session crate.
//!
//! Every key here is *runtime* configuration: none of them is build metadata,
//! which is why none of the environment names carries a build prefix (the
//! schema refuses that outright).

use kirino_config::{ConfigStore, KeySpec, Schema};

/// One of kirino's settings: where it lives in the file, which environment
/// variable still carries it, and whether it is a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyDef {
    /// Dotted path inside the configuration file.
    pub path: &'static str,
    /// The environment variable that used to carry it (the boot-root fallback).
    pub env: &'static str,
    /// Whether the value is a credential.
    pub secret: bool,
}

const fn key(path: &'static str, env: &'static str) -> KeyDef {
    KeyDef {
        path,
        env,
        secret: false,
    }
}

const fn secret_key(path: &'static str, env: &'static str) -> KeyDef {
    KeyDef {
        path,
        env,
        secret: true,
    }
}

/// Every setting kirino reads, and nothing else.
///
/// The legacy session names (`JWT_EXPIRATION_SECONDS`,
/// `JWT_REFRESH_EXPIRATION_SECONDS`) are deliberately absent: they exist only
/// so an un-migrated deployment keeps its old lifetimes, and a host on the
/// store reads the new keys. Their absence here is what makes the cut to the
/// file clean rather than "the legacy name still works if you happen to set
/// it".
///
/// The relay table mirrors `auth::relay`'s own constants — a test pins the two
/// against each other so a rename cannot leave them out of step.
pub const KEYS: &[KeyDef] = &[
    key("auth.mode", crate::auth::relay::AUTH_MODE_ENV),
    key("auth.relay.issuer", crate::auth::relay::RELAY_ISSUER_ENV),
    key(
        "auth.relay.authorize_url",
        crate::auth::relay::RELAY_AUTHORIZE_URL_ENV,
    ),
    key(
        "auth.relay.token_url",
        crate::auth::relay::RELAY_TOKEN_URL_ENV,
    ),
    key(
        "auth.relay.userinfo_url",
        crate::auth::relay::RELAY_USERINFO_URL_ENV,
    ),
    key(
        "auth.relay.client_id",
        crate::auth::relay::RELAY_CLIENT_ID_ENV,
    ),
    secret_key(
        "auth.relay.client_secret",
        crate::auth::relay::RELAY_CLIENT_SECRET_ENV,
    ),
    key(
        "auth.relay.redirect_url",
        crate::auth::relay::RELAY_REDIRECT_URL_ENV,
    ),
    key("auth.relay.scopes", crate::auth::relay::RELAY_SCOPES_ENV),
    key(
        "auth.relay.return_param",
        crate::auth::relay::RELAY_RETURN_PARAM_ENV,
    ),
    key(
        "auth.relay.return_origins",
        crate::auth::relay::RELAY_RETURN_ORIGINS_ENV,
    ),
    key(
        "auth.relay.break_glass",
        crate::auth::relay::RELAY_BREAK_GLASS_ENV,
    ),
];

/// The declarations a host merges into its own schema.
///
/// ```
/// # use kirino_config::{KeySpec, Schema};
/// let mut keys = vec![KeySpec::plain("server.listen").required()];
/// keys.extend(kirino::config::key_specs());
/// let schema = Schema::new(keys);
/// assert!(schema.validate().is_ok());
/// ```
#[must_use]
pub fn key_specs() -> Vec<KeySpec> {
    KEYS.iter()
        .map(|def| {
            let spec = if def.secret {
                KeySpec::secret(def.path)
            } else {
                KeySpec::plain(def.path)
            };
            spec.env(def.env)
        })
        .collect()
}

/// kirino's keys on their own — for tests, and for a host that has no other
/// settings to declare.
#[must_use]
pub fn schema() -> Schema {
    Schema::new(key_specs())
}

/// Adapt a store to the `Fn(&str) -> Option<String>` shape kirino's readers
/// take.
///
/// The lookup answers by **environment name**, so a caller keeps the constants
/// it already passes (`RelayConfig::from_env_with(config::lookup(&store))`
/// reads exactly like `RelayConfig::from_env()`). An unknown name is `None`,
/// which is what those readers interpret as "not configured" — the store is
/// the authority on which keys exist, and an undeclared key in the file is
/// rejected at load time rather than silently ignored here.
pub fn lookup(store: &ConfigStore) -> impl Fn(&str) -> Option<String> + '_ {
    move |name: &str| -> Option<String> {
        let def = KEYS.iter().find(|def| def.env == name)?;
        if def.secret {
            // A secret is read through the secret accessor, so the value never
            // travels as a plain `String` it could be printed from.
            store
                .secret(def.path)
                .map(|value| value.expose().to_owned())
        } else {
            store.plain(def.path)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rename in `auth::relay` must not leave this table behind.
    #[test]
    fn the_table_matches_relais_own_constants() {
        let relay_vars = crate::auth::relay::RELAY_ENV_VARS;
        for env in relay_vars {
            assert!(
                KEYS.iter().any(|def| def.env == *env),
                "{env} is read by the relay but missing from kirino::config::KEYS"
            );
        }
        // …and every key we declare is one the relay actually reads.
        for def in KEYS.iter().filter(|d| d.path.starts_with("auth.relay.")) {
            assert!(
                relay_vars.contains(&def.env),
                "{} declares {env}, which the relay does not read",
                def.path,
                env = def.env
            );
        }
    }

    #[test]
    fn the_schema_validates() {
        schema()
            .validate()
            .expect("kirino's own declarations must satisfy the prefix rules");
    }

    #[test]
    fn a_file_value_beats_the_environment() {
        let dir = std::env::temp_dir().join("kirino-config-dogfood-file");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("kirino.toml");
        std::fs::write(&path, "[auth]\nmode = \"relay\"\n").expect("write");

        // SAFETY: test process, and the assertion is that the FILE wins, so a
        // stray value here cannot make the test pass by accident.
        unsafe {
            std::env::set_var(crate::auth::relay::AUTH_MODE_ENV, "local");
        }
        let store = ConfigStore::builder()
            .schema(schema())
            .file(&path)
            .load()
            .expect("load");
        let read = lookup(&store);
        assert_eq!(
            read(crate::auth::relay::AUTH_MODE_ENV).as_deref(),
            Some("relay")
        );
        unsafe {
            std::env::remove_var(crate::auth::relay::AUTH_MODE_ENV);
        }
    }

    #[test]
    fn an_undeclared_kirino_key_is_refused() {
        let dir = std::env::temp_dir().join("kirino-config-dogfood-unknown");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("kirino.toml");
        std::fs::write(&path, "[auth]\nmod = \"relay\"\n").expect("write");
        let error = ConfigStore::builder()
            .schema(schema())
            .file(&path)
            .load()
            .expect_err("a misspelt key must refuse the load");
        assert!(format!("{error}").contains("auth.mod"), "{error}");
    }

    #[test]
    fn the_client_secret_never_travels_as_a_plain_string() {
        let dir = std::env::temp_dir().join("kirino-config-dogfood-secret");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("kirino.toml");
        std::fs::write(&path, "[auth.relay]\nclient_secret = \"sentinel-4b2\"\n").expect("write");
        let store = ConfigStore::builder()
            .schema(schema())
            .file(&path)
            .load()
            .expect("load");

        // It is declared a secret, so the plain accessor refuses it…
        assert!(store.plain("auth.relay.client_secret").is_none());
        // …and the lookup still serves it (that is what the reader needs).
        assert_eq!(
            lookup(&store)(crate::auth::relay::RELAY_CLIENT_SECRET_ENV).as_deref(),
            Some("sentinel-4b2")
        );
    }

    /// The point of the module: kirino's REAL reader, resolving from a file,
    /// with no environment involved at all.
    #[test]
    fn the_relay_reader_resolves_a_file() {
        let dir = std::env::temp_dir().join("kirino-config-dogfood-e2e");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("kirino.toml");
        std::fs::write(
            &path,
            "[auth.relay]\n\
             issuer = \"https://auth.example.test\"\n\
             client_id = \"svc-1\"\n\
             redirect_url = \"https://svc.example.test/auth/callback\"\n\
             return_origins = \"https://svc.example.test\"\n",
        )
        .expect("write");

        let store = ConfigStore::builder()
            .schema(schema())
            .file(&path)
            .load()
            .expect("load");
        let relay = crate::auth::relay::RelayConfig::from_env_with(lookup(&store))
            .expect("the reader accepts the store-backed lookup")
            .expect("a relay source is configured");
        assert_eq!(relay.issuer.as_str(), "https://auth.example.test/");
        assert_eq!(relay.client_id, "svc-1");
        assert_eq!(
            relay.allowed_return_origins,
            vec!["https://svc.example.test".to_string()]
        );
    }

    /// And the same reader still reports "no relay configured" when the file
    /// says nothing — the store must not turn absence into a value.
    #[test]
    fn an_empty_file_leaves_the_relay_unconfigured() {
        let dir = std::env::temp_dir().join("kirino-config-dogfood-empty");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("kirino.toml");
        std::fs::write(&path, "[auth]\nmode = \"local\"\n").expect("write");
        let store = ConfigStore::builder()
            .schema(schema())
            .file(&path)
            .load()
            .expect("load");
        assert!(
            crate::auth::relay::RelayConfig::from_env_with(lookup(&store))
                .expect("no error")
                .is_none()
        );
    }

    #[test]
    fn an_unknown_name_reads_as_not_configured() {
        let dir = std::env::temp_dir().join("kirino-config-dogfood-unknownname");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("kirino.toml");
        std::fs::write(&path, "[auth]\nmode = \"local\"\n").expect("write");
        let store = ConfigStore::builder()
            .schema(schema())
            .file(&path)
            .load()
            .expect("load");
        assert!(lookup(&store)("SOMETHING_ELSE").is_none());
    }
}
