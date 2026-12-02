//! The ports a host supplies to the [`LoginPipeline`](super::LoginPipeline).
//!
//! Each trait is one thing the pipeline cannot do for itself: read a
//! credential, check a factor, keep a record. Every method returns `Result`,
//! and the pipeline treats every `Err` the same way — the sign-in is refused.
//! That is the fail-closed contract: a store that cannot be reached must not
//! read as "no lockout", "no state" or "wrong password"; it must read as "not
//! now". The one exception is [`LoginAuditSink`], which the pipeline calls
//! best-effort (see the trait).
//!
//! `async_trait` and plain `&str` accounts keep the ports object-safe and
//! backend-agnostic: a host adapts its own tables with a few lines and never
//! changes its schema to kirino's.

use anyhow::Result;
use std::sync::Mutex;

use async_trait::async_trait;

use super::events::LoginEvent;
use crate::{
    auth::mfa::{Factor, Presented},
    rbac::policy::PasswordState,
};

/// What [`CredentialVerifier::verify_password`] established.
///
/// Three values, because the pipeline treats them differently: `Verified`
/// continues, `WrongSecret` is a plain refusal, and `UnknownAccount` is the
/// same refusal **plus** a full hashing cost the pipeline pays on the host's
/// behalf, so an unknown account answers neither faster nor with a different
/// error than a wrong password (the host's verifier should not pay that cost
/// itself, or it is paid twice).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialVerdict {
    /// The secret matches the account's stored credential.
    Verified,
    /// The account exists and the secret does not match.
    WrongSecret,
    /// No such account.
    UnknownAccount,
}

/// Reads and replaces an account's password credential.
///
/// The pipeline never sees a hash: it asks whether a secret is right, and
/// later hands back a fresh hash to store. An account that cannot answer a
/// password prompt at all (deactivated, provisioned through an external
/// sign-in) is the host's call and should be reported as
/// [`WrongSecret`](CredentialVerdict::WrongSecret) **after** paying the hash
/// cost — the shape kirino's own `UserDatabase` adapter keeps.
#[async_trait]
pub trait CredentialVerifier: Send + Sync {
    /// Whether `secret` is the account's password.
    async fn verify_password(&self, account: &str, secret: &str) -> Result<CredentialVerdict>;

    /// Store `password_hash` as the account's password and record `state` as
    /// its password state.
    ///
    /// **One transaction.** The two facts describe one credential: a hash
    /// stored without its `rotated` state reads back as an expired or
    /// bootstrap password, and a state stored without its hash vouches for a
    /// credential that was never set. A host with a real database writes both
    /// in one statement. An implementation that cannot (kirino's own
    /// in-memory `UserDatabase` adapter, whose hash and state live in two
    /// stores) must at least compensate — put the previous hash back when the
    /// state write fails — and still return `Err`, so the change is reported
    /// as failed rather than half-done. The pipeline never retries a change
    /// on an `Err` from this method.
    async fn set_password(
        &self,
        account: &str,
        password_hash: &str,
        state: &PasswordState,
    ) -> Result<()>;
}

/// Lists and verifies an account's second factors.
///
/// The pipeline does the policy — which factors, how many, what is still
/// outstanding — and never the cryptography. [`FactorSource::verify_factor`]
/// is where the host verifies a TOTP against the account's secret **and**
/// accepts it in its replay guard, verifies a WebAuthn assertion, or checks a
/// one-time code against its sender; the pipeline only trusts a `true`.
#[async_trait]
pub trait FactorSource: Send + Sync {
    /// The factors the account has enrolled and enabled.
    ///
    /// Must not list [`Factor::Password`]: the password is the first factor
    /// of every login the pipeline runs, and listing it here would let a
    /// second-factor policy be satisfied by the password alone. The pipeline
    /// drops it defensively; a host that returns it has a bug to fix.
    async fn enabled_factors(&self, account: &str) -> Result<Vec<Factor>>;

    /// Whether `proof` is a valid presentation of `factor` for the account.
    async fn verify_factor(&self, account: &str, factor: &Presented, proof: &str) -> Result<bool>;
}

/// Receives every [`LoginEvent`] the pipeline emits.
///
/// **Best effort by contract.** A sink that fails must not stop a sign-in: a
/// full audit table is an operations problem, and refusing a legitimate login
/// over it would turn a disk into a denial of service. The pipeline logs the
/// failure and continues. A deployment that needs the audit trail to be
/// complete (the GB/T 22239 audit requirement) makes the sink durable and
/// monitored on its own terms — a persistent sink with that guarantee is a
/// separate work package, and this trait is the shape it will implement.
#[async_trait]
pub trait LoginAuditSink: Send + Sync {
    /// Record one event. Errors are logged by the pipeline and otherwise
    /// ignored.
    async fn record(&self, event: &LoginEvent) -> Result<()>;
}

/// A sink that drops every event: the default.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopLoginAuditSink;

#[async_trait]
impl LoginAuditSink for NoopLoginAuditSink {
    async fn record(&self, event: &LoginEvent) -> Result<()> {
        let _ = event;
        Ok(())
    }
}

/// A sink that keeps every event in memory, in order: the reference
/// implementation for a host's wiring tests and for kirino's own.
#[derive(Debug, Default)]
pub struct MemoryLoginAuditSink {
    events: Mutex<Vec<LoginEvent>>,
}

impl MemoryLoginAuditSink {
    /// An empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every event recorded so far, in order.
    ///
    /// Panics only if the internal lock is poisoned (a prior panic while
    /// recording), in which case there is nothing trustworthy to return.
    pub fn events(&self) -> Vec<LoginEvent> {
        self.events.lock().expect("audit sink lock").clone()
    }

    /// Drops every recorded event.
    pub fn clear(&self) {
        self.events.lock().expect("audit sink lock").clear();
    }
}

#[async_trait]
impl LoginAuditSink for MemoryLoginAuditSink {
    async fn record(&self, event: &LoginEvent) -> Result<()> {
        self.events
            .lock()
            .expect("audit sink lock")
            .push(event.clone());
        Ok(())
    }
}
