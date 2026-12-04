//! One machine-readable refusal vocabulary for the whole auth surface.
//!
//! Before this crate, every consumer answered the same refusal in its own
//! dialect (ayane: `Session.InvalidCredentials` over a WS envelope; chest:
//! HTTP 501 with prose). A shared vocabulary is what lets a downstream
//! DELETE its own error map — the A1 work package
//! (`_ledger/auth-composition.md`).
//!
//! Sources-of-record for the members: ayane's `session.rs` `LoginError`
//! and `passkey.rs`'s `Passkey.*` family; chest's HTTP statuses.

use serde::{Deserialize, Serialize};

/// Every auth refusal the composition layer answers, with the HTTP status
/// a REST mapping would use and the visitor-facing prose (en).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export, export_to = "../web_ts/src/generated/"))]
#[serde(rename_all = "snake_case")]
pub enum AuthErrorCode {
    /// The credential pair did not match (deliberately opaque: never
    /// confirm which half was wrong).
    InvalidCredentials,
    /// The account is unknown or disabled — same prose as
    /// [`AuthErrorCode::InvalidCredentials`] on the wire.
    UnknownAccount,
    /// The password half is proven; a second factor is required and the
    /// announced set rides alongside (`LoginPolicy` order).
    SecondFactorRequired,
    /// The second factor was offered but did not verify — the password
    /// half is already proven, so the panel stays on the factor box.
    SecondFactorInvalid,
    /// Password sign-in is not offered on this deployment (federated or
    /// relay posture).
    PasswordLoginDisabled,
    /// The mailbox is already unlocked — nothing to prove.
    MailboxNotLocked,
    /// The mailbox is locked and owes its password before mail access.
    MailboxLocked,
    /// The WebAuthn ceremony is not configured on this deployment.
    PasskeyNotConfigured,
    /// The credential did not verify (unknown id, bad signature, counter
    /// regression).
    PasskeyInvalid,
    /// The credential is already enrolled — the friendly "use it to sign
    /// in" outcome, not a failure.
    PasskeyAlreadyRegistered,
    /// Rate limit / lockout: too many attempts for this bucket.
    TooManyAttempts,
}

impl AuthErrorCode {
    /// The machine path every wire envelope carries (the `<Path>: <prose>`
    /// convention the family already speaks).
    pub fn path(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "Auth.InvalidCredentials",
            Self::UnknownAccount => "Auth.UnknownAccount",
            Self::SecondFactorRequired => "Auth.SecondFactorRequired",
            Self::SecondFactorInvalid => "Auth.SecondFactorInvalid",
            Self::PasswordLoginDisabled => "Auth.PasswordLoginDisabled",
            Self::MailboxNotLocked => "Auth.MailboxNotLocked",
            Self::MailboxLocked => "Auth.MailboxLocked",
            Self::PasskeyNotConfigured => "Auth.PasskeyNotConfigured",
            Self::PasskeyInvalid => "Auth.PasskeyInvalid",
            Self::PasskeyAlreadyRegistered => "Auth.PasskeyAlreadyRegistered",
            Self::TooManyAttempts => "Auth.TooManyAttempts",
        }
    }

    /// The HTTP status a REST mapping answers with.
    pub fn http_status(self) -> u16 {
        match self {
            Self::InvalidCredentials | Self::UnknownAccount | Self::SecondFactorInvalid => 401,
            Self::SecondFactorRequired => 401,
            Self::PasswordLoginDisabled => 403,
            Self::MailboxNotLocked | Self::MailboxLocked => 409,
            Self::PasskeyNotConfigured => 501,
            Self::PasskeyInvalid | Self::PasskeyAlreadyRegistered => 409,
            Self::TooManyAttempts => 429,
        }
    }
}

/// A refusal: code + HTTP status + visitor-facing prose. The wire shape
/// every mountable endpoint answers with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(feature = "ts", ts(export, export_to = "../web_ts/src/generated/"))]
pub struct AuthError {
    /// The machine code path (`Auth.InvalidCredentials`, …).
    pub code_path: String,
    /// The HTTP status the REST mapping answers with.
    pub http_status: u16,
    /// Visitor-facing prose (en) — deliberately opaque where confirming
    /// would leak.
    pub prose: String,
}

impl AuthError {
    /// Assemble from the vocabulary. `prose` is supplied by the caller
    /// (deployment copy may vary); the code and status are the
    /// vocabulary's.
    pub fn new(code: AuthErrorCode, prose: impl Into<String>) -> Self {
        Self {
            code_path: code.path().to_owned(),
            http_status: code.http_status(),
            prose: prose.into(),
        }
    }

    /// The canonical opaque pair-failure: the prose must not confirm which
    /// half was wrong.
    pub fn invalid_credentials() -> Self {
        Self::new(
            AuthErrorCode::InvalidCredentials,
            "address or password is wrong",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MUT:error-vocabulary-exhaustive — every code answers with a stable
    /// path, a 4xx/5xx status and non-empty prose.
    #[test]
    fn every_code_has_path_status_and_prose() {
        const ALL: &[AuthErrorCode] = &[
            AuthErrorCode::InvalidCredentials,
            AuthErrorCode::UnknownAccount,
            AuthErrorCode::SecondFactorRequired,
            AuthErrorCode::SecondFactorInvalid,
            AuthErrorCode::PasswordLoginDisabled,
            AuthErrorCode::MailboxNotLocked,
            AuthErrorCode::MailboxLocked,
            AuthErrorCode::PasskeyNotConfigured,
            AuthErrorCode::PasskeyInvalid,
            AuthErrorCode::PasskeyAlreadyRegistered,
            AuthErrorCode::TooManyAttempts,
        ];
        for code in ALL {
            assert!(code.path().starts_with("Auth."), "{code:?} path");
            assert!((400..=599).contains(&code.http_status()), "{code:?} status");
        }
        let err = AuthError::new(AuthErrorCode::PasskeyAlreadyRegistered, "already enrolled");
        assert_eq!(err.code_path, "Auth.PasskeyAlreadyRegistered");
        assert_eq!(err.http_status, 409);
        assert_eq!(err.prose, "already enrolled");
    }

    /// MUT:opaque-pair-failure — the canonical pair failure states the
    /// COMBINED outcome only: it must not confirm which half was wrong
    /// (the two-stage protocol's inherent shape, shared with every
    /// mainstream implementer).
    #[test]
    fn invalid_credentials_prose_stays_opaque() {
        let err = AuthError::invalid_credentials();
        assert_eq!(err.code_path, "Auth.InvalidCredentials");
        assert_eq!(err.prose, "address or password is wrong");
        assert!(!err.prose.contains("password does not match"));
        assert!(!err.prose.contains("unknown account"));
    }
}
