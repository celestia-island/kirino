//! `kirino-config` — one explicit configuration file for a service, with
//! encrypted values, fail-closed unknown keys and hot reload.
//!
//! # The ruling this crate implements (2026-11-30)
//!
//! *"一个显式指定的配置文件集中环境参数……配置文件本身应当加密非加密都支持……
//! 给 age 和 secrecy 这些都整合进 kirino 的合适的 crate 中，集中用于读写配置文件和
//! 加载密钥，对于下游库来说就是无感知的即开即用，运行期间读取和解密工作乃至重配置
//! 工作由 kirino 上游负责。"*
//!
//! Downstream services therefore never parse TOML, never touch a cipher, and
//! never read `std::env` for a runtime parameter: they declare a [`Schema`]
//! (their keys) and read values from a [`ConfigStore`]. This crate owns the
//! whole path — discovery, parsing, decryption, precedence, unknown-key
//! rejection, and reloading.
//!
//! # Precedence
//!
//! ```text
//! explicit file  >  declared environment variable  >  declared default
//! ```
//!
//! The environment leg exists ONLY for the boot roots that must stay outside
//! the file (DB DSN, the encryption identity, the listen address). After a
//! service is consolidated, its runtime environment holds nothing else; the
//! schema is where that budget is written down and enforced.
//!
//! # Fail-closed, not fail-silent
//!
//! * A key present in the file but absent from the schema is an **error** —
//!   a typo must never be silently ignored, because the service would then
//!   run on a default the operator did not intend.
//! * A required key that resolves to nothing is an **error**, never a default.
//! * A value that cannot be decrypted (wrong identity, tampered ciphertext)
//!   is an **error**; the message never contains the plaintext.
//! * A build-time environment prefix declared as a runtime key (or the
//!   reverse) is an **error**: the two prefixes must not mix
//!   ([`BUILD_ENV_PREFIXES`]).
//!
//! # Values
//!
//! ```toml
//! [providers.github]
//! app_id = "Ov23li..."                       # plain
//!
//! [providers.github.credentials]
//! app_secret = "kx:v1:a2lyaW5vLWVudmVsb3Bl..."  # sealed, base64
//! ```
//!
//! A value that genuinely begins with `kx:v1:` is written `plain:kx:v1:…`
//! and taken literally (see [`ENVELOPE_LITERAL_PREFIX`]); values are trimmed
//! of surrounding whitespace before either check, so indentation cannot flip
//! the meaning. The retired `age:v1:` prefix is an unknown version, not a
//! plaintext value — a leftover must be re-sealed.
//!
//! A whole file may also be sealed (`<service>.toml.kx`, the binary seal
//! format, recognised by the extension). Both shapes are supported; a
//! deployment picks one and does not mix.
//!
//! # Hot reload
//!
//! [`ConfigStore::reload`] re-reads, re-decrypts and atomically swaps the
//! snapshot; readers holding nothing but the store see the new values on
//! their next `get`. [`ConfigStore::watch`] adds a background poller so a
//! service does not have to call `reload` itself.
//!
//! ```
//! use kirino_config::{ConfigStore, KeySpec, Schema};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let dir = std::env::temp_dir().join("kirino-config-doc");
//! std::fs::create_dir_all(&dir)?;
//! let path = dir.join("svc.toml");
//! std::fs::write(&path, "[server]\nlisten = \"127.0.0.1:8080\"\n")?;
//!
//! let store = ConfigStore::builder()
//!     .schema(Schema::new(vec![KeySpec::plain("server.listen").required()]))
//!     .file(&path)
//!     .load()?;
//!
//! assert_eq!(store.require_plain("server.listen")?, "127.0.0.1:8080");
//! # Ok(())
//! # }
//! ```

#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

mod envelope;
mod error;
mod identity;
mod schema;
mod secret;
mod store;
mod watch;

pub use envelope::{
    identity_to_secret, open, seal, ENVELOPE_PREFIX, LITERAL_PREFIX as ENVELOPE_LITERAL_PREFIX,
};
pub use error::{ConfigError, ReloadOutcome, Source};
pub use identity::{IdentitySource, SecretIdentity};
pub use schema::{KeySpec, Kind, Schema, BUILD_ENV_PREFIXES, RUNTIME_ENV_PREFIXES};
pub use secret::SecretValue;
pub use store::{ConfigStore, ConfigStoreBuilder};
pub use watch::{WatchOptions, Watcher};
