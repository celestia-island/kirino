//! Distributed JWT session management for kirino.
//!
//! Provides:
//! - JWT token signing and verification with a shared secret (HS256) or
//!   an Ed25519 key pair, where verify-only services hold no signing key
//!   (see [`config::SessionConfig`]); a post-quantum ML-DSA-65 profile
//!   (FIPS 204 / RFC 9964) is available behind the default-off `mldsa`
//!   crate feature (needs a toolchain ≥ 1.87 per the ml-dsa MSRV)
//! - Session persistence via PostgreSQL (optional `postgres` feature)
//! - Token refresh mechanism (plain, or one-time-use rotation with replay
//!   detection via [`TokenManager::refresh_rotating`])
//! - A single environment entry point for the two session lifetimes
//!   ([`SessionTtlEnv::from_env`] — the `CELESTIA_SESSION_*` spellings,
//!   one release of legacy fallback), which hosts may further override
//! - Refresh-token rotation revocation: an in-memory store bounded by the
//!   refresh TTL plus the verify-leeway grace ([`RefreshRevocationStore`])
//!   that rejects reuse of an already rotated refresh token — no persistent
//!   revocation list (yet)
//! - Accurate online-presence counting for live connections
//!   ([`presence::PresenceRegistry`])
//!
//! # Semantic boundary
//!
//! A session here is an *identity session*: who is authenticated, token
//! lifecycle, refresh and revocation. It is deliberately unrelated to the
//! transport sessions used by JSON-RPC SSE streaming (an id mapped to a
//! push channel, no identity state) — those live in plana's
//! `plana::jsonrpc::session`. Do not conflate the two concepts. The
//! presence registry is likewise transport-owned bookkeeping (which
//! connections are alive *right now*), not identity state.
//!
//! # Example
//! ```ignore
//! use kirino-session::{TokenManager, SessionConfig};
//!
//! let config = SessionConfig::new("my-secret-key");
//! let manager = TokenManager::new(config);
//!
//! let token = manager.sign(&claims)?;
//! let verified = manager.verify(&token)?;
//! ```

pub mod auth_surface;
mod config;
mod error;
mod manager;
pub mod middleware;
mod one_shot;
pub mod presence;
#[cfg(feature = "relay")]
pub mod relay_session;
mod revocation;
pub mod server_session;
#[cfg(feature = "postgres")]
pub mod store;
mod token;

#[cfg(feature = "config")]
pub use config::file as config_file;
pub use config::{SessionConfig, SessionTtlEnv};
pub use error::{SessionError, SessionResult};
pub use manager::TokenManager;
pub use one_shot::OneShotStore;
pub use presence::{PresenceLease, PresenceRecord, PresenceRegistry, DEFAULT_IDLE_TIMEOUT};
#[cfg(feature = "relay")]
pub use relay_session::{
    begin, clear_binding_cookie, complete, BeginRedirect, RelaySessionContext, RelaySessionError,
    SignedIn, BINDING_COOKIE, DEFAULT_ATTEMPT_TTL_SECS,
};
pub use revocation::RefreshRevocationStore;
pub use server_session::{
    CookiePolicy, CookieRefusal, InMemoryServerSessionStore, ServerSession, ServerSessionStore,
    SessionCheck, SessionCookie, SessionRefusal, SessionTokens, DEFAULT_ABSOLUTE_SECS,
    DEFAULT_IDLE_SECS,
};
pub use token::{TokenClaims, TokenPair, TokenType};
