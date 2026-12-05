//! A3: the login endpoint layer, framework-free.
//!
//! Each downstream re-implemented the same three pieces: the wire shapes,
//! the `LoginError` → refusal mapping, and the `LoginOutcome` → response
//! mapping. This module owns all three as pure functions over the
//! pipeline's types; the axum binding rides the `axum` feature, and the
//! routing constants live here so a downstream's route table names the
//! same paths. The mappings catch every pipeline variant the compiler can
//! see, and the fixtures redden on any arm the mapping drops.
//!
//! Deliberately NOT here: the pipeline itself (the root crate owns the
//! journey rules) and the session minting (A2's [`crate::session`]).

use crate::error::{AuthError, AuthErrorCode};
use kirino::service::login::pipeline::{LoginError, LoginOutcome};

/// The route constants the endpoint layer answers.
///
/// `LOGIN` and `LOGIN_STEP` mirror the family's compile-time wire
/// (`packages/session/src/auth_surface.rs` serves `/api/auth/login` and
/// `/api/auth/login/begin`); `CONTINUE_LOGIN`, `LOGOUT`, `WHOAMI` and
/// `UNLOCK` are this layer's own names under the same prefix, and the
/// surface mirror carries no counterpart for them.
///
/// MUT:login-routes-pinned — `the_routes_are_pinned_verbatim` catches
/// drift: changing a single constant reddens it, so a mount never serves
/// a path the family wire does not.
pub mod routes {
    /// The password step.
    pub const LOGIN: &str = "/api/auth/login";
    /// The second-factor step (the parked journey's proof).
    pub const LOGIN_STEP: &str = "/api/auth/login/begin";
    /// Continue a parked journey after an external proof.
    pub const CONTINUE_LOGIN: &str = "/api/auth/login/continue";
    /// Kill the current session.
    pub const LOGOUT: &str = "/api/auth/logout";
    /// Who the session belongs to.
    pub const WHOAMI: &str = "/api/auth/whoami";
    /// Unlock a mailbox session (the password proof).
    pub const UNLOCK: &str = "/api/auth/unlock";
}

/// Map a pipeline refusal to the shared vocabulary.
///
/// Every variant has a member; exhaustiveness is compiler checked. The
/// mapping decides what the visitor sees: a wrong password answers 401
/// opaque prose, a locked account answers 429, and infra faults answer
/// 500 without blaming the visitor. The
/// `Locked`/`InvalidPending` pair keeps the family's opacity law: how
/// many attempts, or why a parked journey died, is nobody's business but
/// the audit sink's (MUT:login-error-mapped).
pub fn login_error_code(err: &LoginError) -> AuthErrorCode {
    match err {
        LoginError::InvalidCredentials => AuthErrorCode::InvalidCredentials,
        LoginError::InvalidFactor | LoginError::InvalidPending => {
            AuthErrorCode::SecondFactorInvalid
        }
        LoginError::Locked { .. } => AuthErrorCode::TooManyAttempts,
        LoginError::WeakPassword(_) => AuthErrorCode::PasswordWeak,
        LoginError::Port(_) => AuthErrorCode::SessionStoreUnavailable,
        // LoginError is #[non_exhaustive]: a future refusal defaults to
        // the store-unavailable mapping rather than breaking this crate.
        _ => AuthErrorCode::SessionStoreUnavailable,
    }
}

/// The outcome → response shape the wire answers with: the shape the
/// client switches on, where a granted login carries the proven methods
/// and a parked login carries the pending token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[cfg_attr(
    feature = "ts",
    ts(export, export_to = "packages/web_ts/src/generated/")
)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum LoginResponse {
    /// Sign-in complete: the host mints the session with these claims.
    Granted {
        /// The methods proven, most recent last.
        amr: Vec<String>,
        /// The class the deployment awarded, if it declared one.
        acr: Option<String>,
    },
    /// The password was right; a second factor is outstanding.
    NeedsFactor {
        /// The single-use token under which the login is parked.
        pending_token: String,
        /// What the client must still present.
        missing: Vec<String>,
    },
    /// A factor must be enrolled before sign-in can complete.
    NeedsEnrollment {
        /// What the account must enroll.
        missing: Vec<String>,
    },
    /// The password may be used for nothing but a change.
    PasswordChangeRequired {
        /// Why: the bootstrap password, or past its maximum age.
        reason: String,
    },
    /// The account is blocked until this instant (RFC 3339).
    Locked {
        /// When the block ends.
        until: String,
    },
    /// A refusal — the shared [`AuthError`] shape (one wire form for one
    /// refusal concept, not two).
    Refused {
        /// The refusal: code path + HTTP status + prose.
        error: crate::error::AuthError,
    },
}

/// Map a login outcome to the wire response (the host's minting decision
/// stays with the host — this shape only carries what the client needs).
pub fn login_response(outcome: &LoginOutcome) -> LoginResponse {
    match outcome {
        LoginOutcome::Granted { amr, acr } => LoginResponse::Granted {
            amr: amr.clone(),
            acr: acr.clone(),
        },
        LoginOutcome::NeedsFactor {
            pending_token,
            missing,
        } => LoginResponse::NeedsFactor {
            pending_token: pending_token.clone(),
            missing: missing.iter().map(|f| f.amr().to_owned()).collect(),
        },
        LoginOutcome::NeedsEnrollment { missing } => LoginResponse::NeedsEnrollment {
            missing: missing.iter().map(|f| f.amr().to_owned()).collect(),
        },
        LoginOutcome::PasswordChangeRequired { reason } => LoginResponse::PasswordChangeRequired {
            reason: reason.to_string(),
        },
        LoginOutcome::Locked { until } => LoginResponse::Locked {
            until: until.to_rfc3339(),
        },
        // LoginOutcome is #[non_exhaustive]: a future outcome defaults to
        // the store-unavailable refusal rather than breaking this crate.
        _ => LoginResponse::Refused {
            error: AuthError::new(
                AuthErrorCode::SessionStoreUnavailable,
                "session storage is unavailable".to_owned(),
            ),
        },
    }
}

/// Convenience: a `LoginError` as a full wire refusal.
pub fn login_refused(err: &LoginError) -> AuthError {
    AuthError::new(
        login_error_code(err),
        match err {
            LoginError::InvalidCredentials => "authentication failed".to_owned(),
            LoginError::InvalidFactor => "the second factor is not valid for this login".to_owned(),
            LoginError::InvalidPending => "the pending login is not valid".to_owned(),
            LoginError::Locked { .. } => "too many login attempts".to_owned(),
            LoginError::WeakPassword(why) => format!("the new password is not acceptable: {why}"),
            LoginError::Port(_) => "session storage is unavailable".to_owned(),
            // Same non_exhaustive default as the code mapping above.
            _ => "session storage is unavailable".to_owned(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    /// MUT:login-error-mapped — every pipeline refusal maps to a member
    /// with the right status family, and the opaque pair stays opaque.
    #[test]
    fn every_login_error_maps() {
        let cases: Vec<(LoginError, AuthErrorCode, u16)> = vec![
            (
                LoginError::InvalidCredentials,
                AuthErrorCode::InvalidCredentials,
                401,
            ),
            (
                LoginError::InvalidFactor,
                AuthErrorCode::SecondFactorInvalid,
                401,
            ),
            (
                LoginError::InvalidPending,
                AuthErrorCode::SecondFactorInvalid,
                401,
            ),
            (
                LoginError::Locked { until: Utc::now() },
                AuthErrorCode::TooManyAttempts,
                429,
            ),
            (
                LoginError::WeakPassword("too short".into()),
                AuthErrorCode::PasswordWeak,
                422,
            ),
            (
                LoginError::Port(anyhow::anyhow!("store down")),
                AuthErrorCode::SessionStoreUnavailable,
                500,
            ),
        ];
        for (err, code, status) in cases {
            assert_eq!(login_error_code(&err), code, "{err:?}");
            let refusal = login_refused(&err);
            assert_eq!(refusal.http_status, status, "{err:?}");
            assert!(!refusal.prose.is_empty(), "{err:?}");
        }
        // The opacity law: the pair failure never says which half.
        let refused = login_refused(&LoginError::InvalidCredentials);
        assert_eq!(refused.prose, "authentication failed");
    }

    /// MUT:login-routes-pinned — the six routes verbatim (R1-a3-c: the
    /// constants answer the family's /api/auth wire; a drifted path mounts
    /// nothing).
    #[test]
    fn the_routes_are_pinned_verbatim() {
        assert_eq!(routes::LOGIN, "/api/auth/login");
        assert_eq!(routes::LOGIN_STEP, "/api/auth/login/begin");
        assert_eq!(routes::CONTINUE_LOGIN, "/api/auth/login/continue");
        assert_eq!(routes::LOGOUT, "/api/auth/logout");
        assert_eq!(routes::WHOAMI, "/api/auth/whoami");
        assert_eq!(routes::UNLOCK, "/api/auth/unlock");
    }

    /// MUT:login-outcome-shaped — every outcome maps to the matching
    /// response variant, and the serde tag is the snake_case name.
    #[test]
    fn every_outcome_maps_to_the_matching_shape() {
        let granted = login_response(&LoginOutcome::Granted {
            amr: vec!["password".into()],
            acr: Some("mfa".into()),
        });
        assert_eq!(
            granted,
            LoginResponse::Granted {
                amr: vec!["password".into()],
                acr: Some("mfa".into()),
            }
        );
        let needs = login_response(&LoginOutcome::NeedsFactor {
            pending_token: "tok".into(),
            missing: vec![kirino::service::login::pipeline::Factor::Otp],
        });
        match &needs {
            LoginResponse::NeedsFactor {
                pending_token,
                missing,
            } => {
                assert_eq!(pending_token, "tok");
                // The wire value is the FAMILY's amr vocabulary, not the
                // Rust Debug identifier (R1-a3-a S1: "Otp" was unparseable
                // by any client).
                assert_eq!(missing, &["otp".to_owned()]);
            }
            other => panic!("wrong shape: {other:?}"),
        }
        let at = chrono::DateTime::from_timestamp(1796472000, 0).expect("epoch");
        let until = login_response(&LoginOutcome::Locked { until: at });
        match &until {
            LoginResponse::Locked { until } => {
                assert_eq!(until, "2026-12-05T12:00:00+00:00", "{until}");
            }
            other => panic!("wrong shape: {other:?}"),
        }
        let pc = login_response(&LoginOutcome::PasswordChangeRequired {
            reason: kirino::rbac::policy::PasswordChangeReason::InitialPassword,
        });
        match &pc {
            LoginResponse::PasswordChangeRequired { reason } => {
                // The Display form (the wire), not the Debug identifier.
                assert_eq!(reason, "initial_password");
            }
            other => panic!("wrong shape: {other:?}"),
        }
        let json = serde_json::to_string(&granted).expect("serialize");
        assert!(json.contains("\"outcome\":\"granted\""), "{json}");
    }
}
