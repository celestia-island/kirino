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
///
/// Scope note: the session-lifecycle/transport codes only one family emits
/// (handoff/claim/identity/OAuth) join with A2/A5 — see the crate docs.
/// `SecondFactorRequired` rides as a bare 401 code for now; carrying the
/// announced factor set as a payload is an A3 decision (the vocabulary
/// member deliberately stays unit-structured until then).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(
    feature = "ts",
    ts(export, export_to = "packages/web_ts/src/generated/")
)]
#[serde(rename_all = "snake_case")]
pub enum AuthErrorCode {
    /// The credential pair did not match (deliberately opaque: never
    /// confirm which half was wrong).
    InvalidCredentials,
    /// The account is unknown or disabled — same wire code family as
    /// [`AuthErrorCode::InvalidCredentials`], distinct path for auditing.
    UnknownAccount,
    /// The password half is proven; a second factor is required. The
    /// announced set travels as a payload only from A3 on (the vocabulary
    /// member stays unit-structured until then).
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
    /// A2: the session token expired — sign in again.
    SessionExpired,
    /// A2: the session token was revoked (logout / admin revocation).
    SessionRevoked,
    /// A2: the session token is malformed or otherwise unverifiable.
    SessionInvalid,
    /// A3: the proposed password fails the strength rules — 422, the
    /// client can fix it and retry.
    PasswordWeak,
    /// A5: the federated flow failed (a replayed state, a binding that is
    /// not this browser's, an untrustworthy provider answer) — 400, and
    /// deliberately opaque about which.
    OauthFailed,
    /// A5: the provider itself declined (the visitor cancelled at the
    /// provider) — 403, a deliberate refusal, not an attack.
    OauthProviderDenied,
    /// A6: the CSRF double submit did not match — 403, the request did not
    /// come from a page this deployment served.
    CsrfInvalid,
    /// A7: registration needs an invitation and the request carried none
    /// — 403.
    InvitationRequired,
    /// A7: the invitation is used, revoked or expired — 410 (the link is
    /// gone, not merely forbidden).
    InvitationInvalid,
    /// A7: this installation seeds its first account out of band, so the
    /// public surface is closed even while empty — 403.
    RegistrationClosed,
    /// A2: the session store or its keys are broken — a server-side
    /// fault, not a visitor error.
    SessionStoreUnavailable,
    /// A2: an auth facility this instance legitimately lacks (a
    /// verify-only token manager, an unconfigured ceremony) — 503, the
    /// visitor should retry elsewhere, not retry here.
    AuthFacilityUnavailable,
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
            Self::SessionExpired => "Auth.SessionExpired",
            Self::SessionRevoked => "Auth.SessionRevoked",
            Self::SessionInvalid => "Auth.SessionInvalid",
            Self::SessionStoreUnavailable => "Auth.SessionStoreUnavailable",
            Self::AuthFacilityUnavailable => "Auth.AuthFacilityUnavailable",
            Self::PasswordWeak => "Auth.PasswordWeak",
            Self::OauthFailed => "Auth.OAuthFailed",
            Self::OauthProviderDenied => "Auth.OAuthProviderDenied",
            Self::CsrfInvalid => "Auth.CsrfInvalid",
            Self::InvitationRequired => "Auth.InvitationRequired",
            Self::InvitationInvalid => "Auth.InvitationInvalid",
            Self::RegistrationClosed => "Auth.RegistrationClosed",
        }
    }

    /// The HTTP status a REST mapping answers with.
    pub fn http_status(self) -> u16 {
        match self {
            Self::InvalidCredentials
            | Self::UnknownAccount
            | Self::SecondFactorRequired
            | Self::SecondFactorInvalid => 401,
            Self::PasswordLoginDisabled => 403,
            Self::MailboxNotLocked | Self::MailboxLocked => 409,
            Self::PasskeyNotConfigured => 501,
            Self::PasskeyInvalid | Self::PasskeyAlreadyRegistered => 409,
            Self::TooManyAttempts => 429,
            Self::SessionExpired | Self::SessionRevoked | Self::SessionInvalid => 401,
            Self::SessionStoreUnavailable => 500,
            Self::AuthFacilityUnavailable => 503,
            Self::PasswordWeak => 422,
            Self::OauthFailed => 400,
            Self::OauthProviderDenied => 403,
            Self::CsrfInvalid => 403,
            Self::InvitationRequired => 403,
            Self::InvitationInvalid => 410,
            Self::RegistrationClosed => 403,
        }
    }
}

/// A refusal: code + HTTP status + visitor-facing prose. The wire shape
/// every mountable endpoint answers with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(
    feature = "ts",
    ts(export, export_to = "packages/web_ts/src/generated/")
)]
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

    /// The complete vocabulary. Adding a variant without adding it here
    /// reddens [`all_codes_are_pinned`] — a new refusal cannot slip in
    /// silently (R1-a1-b M8e).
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
        AuthErrorCode::SessionExpired,
        AuthErrorCode::SessionRevoked,
        AuthErrorCode::SessionInvalid,
        AuthErrorCode::SessionStoreUnavailable,
        AuthErrorCode::AuthFacilityUnavailable,
        AuthErrorCode::PasswordWeak,
        AuthErrorCode::OauthFailed,
        AuthErrorCode::OauthProviderDenied,
        AuthErrorCode::CsrfInvalid,
        AuthErrorCode::InvitationRequired,
        AuthErrorCode::InvitationInvalid,
        AuthErrorCode::RegistrationClosed,
    ];

    /// MUT:error-vocabulary-complete — the fixture IS the vocabulary:
    /// every enum variant appears here exactly once, and the exhaustive
    /// match fails to compile until a new variant is named here too.
    #[test]
    fn all_codes_are_pinned() {
        for code in ALL {
            let label = match code {
                AuthErrorCode::InvalidCredentials => "invalid credentials",
                AuthErrorCode::UnknownAccount => "unknown account",
                AuthErrorCode::SecondFactorRequired => "second factor required",
                AuthErrorCode::SecondFactorInvalid => "second factor invalid",
                AuthErrorCode::PasswordLoginDisabled => "password login disabled",
                AuthErrorCode::MailboxNotLocked => "mailbox not locked",
                AuthErrorCode::MailboxLocked => "mailbox locked",
                AuthErrorCode::PasskeyNotConfigured => "passkey not configured",
                AuthErrorCode::PasskeyInvalid => "passkey invalid",
                AuthErrorCode::PasskeyAlreadyRegistered => "already registered",
                AuthErrorCode::TooManyAttempts => "too many attempts",
                AuthErrorCode::SessionExpired => "session expired",
                AuthErrorCode::SessionRevoked => "session revoked",
                AuthErrorCode::SessionInvalid => "session invalid",
                AuthErrorCode::SessionStoreUnavailable => "session store unavailable",
                AuthErrorCode::PasswordWeak => "password weak",
                AuthErrorCode::OauthFailed => "oauth failed",
                AuthErrorCode::OauthProviderDenied => "oauth provider denied",
                AuthErrorCode::CsrfInvalid => "csrf invalid",
                AuthErrorCode::InvitationRequired => "invitation required",
                AuthErrorCode::InvitationInvalid => "invitation invalid",
                AuthErrorCode::RegistrationClosed => "registration closed",
                AuthErrorCode::AuthFacilityUnavailable => "auth facility unavailable",
            };
            assert!(!label.is_empty(), "{code:?}");
        }
        assert_eq!(ALL.len(), 23, "the vocabulary has 23 members");
    }

    /// MUT:error-path-per-member — every member's path and status is
    /// pinned VERBATIM; a wrong-but-plausible name or an in-range but
    /// wrong status reddens (R1-a1-b M8c/M8d).
    #[test]
    fn every_path_and_status_is_pinned_verbatim() {
        let expected = [
            (
                AuthErrorCode::InvalidCredentials,
                "Auth.InvalidCredentials",
                401,
            ),
            (AuthErrorCode::UnknownAccount, "Auth.UnknownAccount", 401),
            (
                AuthErrorCode::SecondFactorRequired,
                "Auth.SecondFactorRequired",
                401,
            ),
            (
                AuthErrorCode::SecondFactorInvalid,
                "Auth.SecondFactorInvalid",
                401,
            ),
            (
                AuthErrorCode::PasswordLoginDisabled,
                "Auth.PasswordLoginDisabled",
                403,
            ),
            (
                AuthErrorCode::MailboxNotLocked,
                "Auth.MailboxNotLocked",
                409,
            ),
            (AuthErrorCode::MailboxLocked, "Auth.MailboxLocked", 409),
            (
                AuthErrorCode::PasskeyNotConfigured,
                "Auth.PasskeyNotConfigured",
                501,
            ),
            (AuthErrorCode::PasskeyInvalid, "Auth.PasskeyInvalid", 409),
            (
                AuthErrorCode::PasskeyAlreadyRegistered,
                "Auth.PasskeyAlreadyRegistered",
                409,
            ),
            (AuthErrorCode::TooManyAttempts, "Auth.TooManyAttempts", 429),
            (AuthErrorCode::SessionExpired, "Auth.SessionExpired", 401),
            (AuthErrorCode::SessionRevoked, "Auth.SessionRevoked", 401),
            (AuthErrorCode::SessionInvalid, "Auth.SessionInvalid", 401),
            (
                AuthErrorCode::SessionStoreUnavailable,
                "Auth.SessionStoreUnavailable",
                500,
            ),
            (
                AuthErrorCode::AuthFacilityUnavailable,
                "Auth.AuthFacilityUnavailable",
                503,
            ),
            (AuthErrorCode::PasswordWeak, "Auth.PasswordWeak", 422),
            (AuthErrorCode::OauthFailed, "Auth.OAuthFailed", 400),
            (
                AuthErrorCode::OauthProviderDenied,
                "Auth.OAuthProviderDenied",
                403,
            ),
            (AuthErrorCode::CsrfInvalid, "Auth.CsrfInvalid", 403),
            (
                AuthErrorCode::InvitationRequired,
                "Auth.InvitationRequired",
                403,
            ),
            (
                AuthErrorCode::InvitationInvalid,
                "Auth.InvitationInvalid",
                410,
            ),
            (
                AuthErrorCode::RegistrationClosed,
                "Auth.RegistrationClosed",
                403,
            ),
        ];
        assert_eq!(
            expected.len(),
            ALL.len(),
            "the pin table covers every member"
        );
        // COUNT alone accepts an equal-magnitude substitution; both the
        // pin table and ALL must name each member EXACTLY once
        // (R1-a6-b S3).
        let pinned: std::collections::BTreeSet<&str> =
            expected.iter().map(|(code, _, _)| code.path()).collect();
        assert_eq!(pinned.len(), ALL.len(), "the pin table is a bijection");
        let listed: std::collections::BTreeSet<&str> = ALL.iter().map(|c| c.path()).collect();
        assert_eq!(listed.len(), ALL.len(), "ALL names each member once");
        for (code, path, status) in expected {
            assert_eq!(code.path(), path, "{code:?}");
            assert_eq!(code.http_status(), status, "{code:?}");
        }
    }

    /// MUT:error-wire-spelling — the serde form is snake_case; dropping
    /// the attribute would silently flip the wire spelling to
    /// `InvalidCredentials` (R1-a1-b M8b). Pinned by executed round-trip.
    #[test]
    fn the_wire_spelling_is_snake_case() {
        // EVERY member's wire string pinned verbatim (R9-A: a
        // #[serde(rename)] on one variant left the two-sample round-trip
        // green) — this loop is the exhaustive spelling pin.
        let expected = [
            (AuthErrorCode::InvalidCredentials, "invalid_credentials"),
            (AuthErrorCode::UnknownAccount, "unknown_account"),
            (
                AuthErrorCode::SecondFactorRequired,
                "second_factor_required",
            ),
            (AuthErrorCode::SecondFactorInvalid, "second_factor_invalid"),
            (
                AuthErrorCode::PasswordLoginDisabled,
                "password_login_disabled",
            ),
            (AuthErrorCode::MailboxNotLocked, "mailbox_not_locked"),
            (AuthErrorCode::MailboxLocked, "mailbox_locked"),
            (
                AuthErrorCode::PasskeyNotConfigured,
                "passkey_not_configured",
            ),
            (AuthErrorCode::PasskeyInvalid, "passkey_invalid"),
            (
                AuthErrorCode::PasskeyAlreadyRegistered,
                "passkey_already_registered",
            ),
            (AuthErrorCode::TooManyAttempts, "too_many_attempts"),
            (AuthErrorCode::SessionExpired, "session_expired"),
            (AuthErrorCode::SessionRevoked, "session_revoked"),
            (AuthErrorCode::SessionInvalid, "session_invalid"),
            (
                AuthErrorCode::SessionStoreUnavailable,
                "session_store_unavailable",
            ),
            (
                AuthErrorCode::AuthFacilityUnavailable,
                "auth_facility_unavailable",
            ),
            (AuthErrorCode::PasswordWeak, "password_weak"),
            (AuthErrorCode::OauthFailed, "oauth_failed"),
            (AuthErrorCode::OauthProviderDenied, "oauth_provider_denied"),
            (AuthErrorCode::CsrfInvalid, "csrf_invalid"),
            (AuthErrorCode::InvitationRequired, "invitation_required"),
            (AuthErrorCode::InvitationInvalid, "invitation_invalid"),
            (AuthErrorCode::RegistrationClosed, "registration_closed"),
        ];
        assert_eq!(expected.len(), ALL.len());
        for (code, wire) in expected {
            let json = serde_json::to_string(&code).expect("serialize");
            assert_eq!(json, format!("\"{wire}\""), "{code:?}");
            let back: AuthErrorCode = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, code);
        }
    }

    /// MUT:error-assembly — `AuthError::new` carries the code's own path
    /// and status (never a hardcoded default).
    #[test]
    fn assembly_carries_the_code_not_a_default() {
        let err = AuthError::new(AuthErrorCode::PasskeyAlreadyRegistered, "already enrolled");
        assert_eq!(err.code_path, "Auth.PasskeyAlreadyRegistered");
        assert_eq!(err.http_status, 409);
        assert_eq!(err.prose, "already enrolled");
        let other = AuthError::new(AuthErrorCode::TooManyAttempts, "slow down");
        assert_eq!(other.http_status, 429);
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
        // Neither half may be named as THE failing one.
        assert!(!err.prose.contains("password does not match"));
        assert!(!err.prose.contains("unknown account"));
        assert!(!err.prose.contains("wrong password"));
    }
}
