//! # kirino-auth-server
//!
//! The auth **composition layer** (2026-12-04 ruling): the protocol cores in
//! [`kirino::auth`] are complete but publish no routes, no wire error codes
//! and no session plumbing — every downstream (chest, ayane) re-implemented
//! its own. This crate owns that composition:
//!
//! * [`error::AuthError`] — one machine-readable code → HTTP status + prose
//!   vocabulary for every auth refusal (replaces the per-consumer
//!   `Session.*` / HTTP-501 answers);
//! * (follow-ups) mountable endpoints over `AuthService`, the session store
//!   plumbing, the passkey roster, cookie/CSRF.
//!
//! The crate depends on the protocol cores and adds **no** new cryptography.
//! Everything crossing to the UI is exported through ts-rs (`ts` feature).

pub mod error;

pub use error::{AuthError, AuthErrorCode};
