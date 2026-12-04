//! A2: the session plumbing under one roof.
//!
//! Downstream re-implemented the same two pieces for every deployment: the
//! session assets (the store, the token manager, the cookie policy) and
//! the mapping from a [`SessionError`] to a visitor-facing refusal. The
//! re-exports make kirino-auth-server the single import; the mapping is
//! the vocabulary's own.
//!
//! Not lifted (deliberately): the HTTP middleware and the actix extractors
//! stay in kirino-session — they are framework-bound, and this crate is
//! framework-free until A3.

pub use kirino_session::server_session::{
    CookiePolicy, InMemoryServerSessionStore, ServerSession, ServerSessionStore, SessionCookie,
    SessionTokens,
};
pub use kirino_session::SessionError;
pub use kirino_session::TokenManager;

use crate::error::{AuthError, AuthErrorCode};

/// Map a session failure to the shared refusal vocabulary. Every
/// [`SessionError`] variant has a member — exhaustiveness is compiler
/// checked, and the mapping is the one a downstream would have written
/// by hand (MUT:session-error-mapped).
pub fn auth_error_for(err: &SessionError) -> AuthError {
    let (code, prose): (AuthErrorCode, String) = match err {
        SessionError::Jwt(_) | SessionError::InvalidToken(_) => (
            AuthErrorCode::SessionInvalid,
            "the session token is not verifiable".to_owned(),
        ),
        SessionError::Expired(at) => (
            AuthErrorCode::SessionExpired,
            format!("the session expired at {at} — sign in again"),
        ),
        SessionError::Revoked => (
            AuthErrorCode::SessionRevoked,
            "the session was revoked".to_owned(),
        ),
        SessionError::SigningUnavailable => (
            AuthErrorCode::SessionKeysMisconfigured,
            "signing is unavailable on this instance (verify-only)".to_owned(),
        ),
        SessionError::Keys(what) => (
            AuthErrorCode::SessionKeysMisconfigured,
            format!("token keys are misconfigured: {what}"),
        ),
        SessionError::Io(what) => (
            AuthErrorCode::SessionKeysMisconfigured,
            format!("session storage is unavailable: {what}"),
        ),
        #[cfg(feature = "postgres")]
        SessionError::Db(what) => (
            AuthErrorCode::SessionKeysMisconfigured,
            format!("session storage is unavailable: {what}"),
        ),
        SessionError::Other(what) => (
            AuthErrorCode::SessionInvalid,
            format!("session state is not verifiable: {what}"),
        ),
    };
    AuthError::new(code, prose)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::AuthErrorCode;

    /// MUT:session-mapping-exhaustive — every SessionError variant maps
    /// to a live vocabulary member with the right status family.
    #[test]
    fn every_session_error_maps() {
        let cases: Vec<(SessionError, AuthErrorCode, u16)> = vec![
            (
                SessionError::InvalidToken("garbage".into()),
                AuthErrorCode::SessionInvalid,
                401,
            ),
            (
                SessionError::Expired(chrono::Utc::now()),
                AuthErrorCode::SessionExpired,
                401,
            ),
            (SessionError::Revoked, AuthErrorCode::SessionRevoked, 401),
            (
                SessionError::SigningUnavailable,
                AuthErrorCode::SessionKeysMisconfigured,
                500,
            ),
            (
                SessionError::Keys("no key".into()),
                AuthErrorCode::SessionKeysMisconfigured,
                500,
            ),
            (
                SessionError::Io(std::io::Error::other("disk")),
                AuthErrorCode::SessionKeysMisconfigured,
                500,
            ),
            (
                SessionError::Other("odd".into()),
                AuthErrorCode::SessionInvalid,
                401,
            ),
        ];
        for (err, code, status) in cases {
            let mapped = auth_error_for(&err);
            assert_eq!(mapped.code_path, code.path(), "{err:?}");
            assert_eq!(mapped.http_status, status, "{err:?}");
        }
    }

    /// MUT:session-re-exports-live — the composition re-exports resolve
    /// and construct (a downstream's one-stop import actually works).
    #[test]
    fn the_re_exports_construct() {
        let store = InMemoryServerSessionStore::new();
        drop(store);
        let manager = TokenManager::new(kirino_session::SessionConfig::new(
            "a-test-signing-secret-of sufficient length for the HS256 profile",
        ));
        drop(manager);
        let _policy = CookiePolicy::strict();
    }
}
