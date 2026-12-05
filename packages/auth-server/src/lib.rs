//! # kirino-auth-server
//!
//! The auth **composition layer** (2026-12-04 ruling): the protocol cores in
//! `kirino::auth` are complete but publish no routes, no wire error codes
//! and no session plumbing — every downstream (chest, ayane) re-implemented
//! its own. This crate owns that composition:
//!
//! * [`error::AuthError`] — one machine-readable code → HTTP status + prose
//!   vocabulary for every auth refusal (replaces the per-consumer
//!   `Session.*` / HTTP-501 answers);
//! * [`login`] — the login wire shapes and the pipeline mappings, framework
//!   free; and, behind the optional `axum` feature, `handlers` — the six
//!   `/api/auth/...` routes mounted over a `LoginPipeline` and a session
//!   `TokenManager`;
//! * [`session`] — the session store / token manager / cookie plumbing and the
//!   `SessionError` → refusal mapping;
//! * (follow-ups) the passkey roster, cookie/CSRF wiring.
//!
//! ## Vocabulary scope
//!
//! [`AuthErrorCode`] covers the SHARED refusal tree both families answer
//! today (credentials, second factor, mailbox lock, passkey, rate limit).
//! The session-lifecycle/transport codes only one family emits (ayane's
//! `HandoffInvalid` / `Claim*` / `IdentityUnknown` / `OAuth*`, chest's
//! `Required` / `Store`) join with the A2/A5 work packages that produce
//! them — they are per-consumer today by design, and the enum admits them
//! additively.

pub mod cookie;
pub mod error;
#[cfg(feature = "axum")]
pub mod handlers;
/// A3's endpoint layer composes the root pipeline's types
/// (`LoginError`/`LoginOutcome` are its whole subject), so the module
/// rides the `login-pipeline` feature — `--no-default-features` builds
/// the vocabulary, the session plumbing and the gates without it.
#[cfg(feature = "login-pipeline")]
pub mod login;
/// A4 roster composes the WebAuthn ceremony types, so the module
/// rides the `passkey` feature (the ceremony itself is upstream).
#[cfg(feature = "oauth")]
pub mod oauth;
#[cfg(feature = "passkey")]
pub mod passkey;
#[cfg(feature = "refresh")]
pub mod refresh;
pub mod registration;
pub mod session;

pub use error::{AuthError, AuthErrorCode};
