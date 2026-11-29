#[cfg(feature = "auth-jwt")]
pub mod basic;
pub mod one_time;
// Ungated on purpose: the revocation trait mentions no JWT type, and the
// `rbac-db-session` database backend implements it with `auth-jwt` off.
pub mod revocation;
pub mod service;

use anyhow::Result;

pub use revocation::RevocationBackend;

pub trait Credential {
    /// Verifies the given token against the stored credential.
    ///
    /// # Errors
    ///
    /// Returns an error if verification fails due to an internal error.
    fn verify(&self, token: &str) -> Result<bool>;
}
