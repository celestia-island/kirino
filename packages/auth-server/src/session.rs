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

pub use kirino_session::{
    server_session::{
        CookiePolicy, CookieRefusal, InMemoryServerSessionStore, ServerSession, ServerSessionStore,
        SessionCheck, SessionCookie, SessionRefusal, SessionTokens,
    },
    // A3.1: the claims a granted token is minted under and the manager's own
    // token type — the handler layer signs with these.
    SessionError,
    TokenClaims,
    TokenManager,
    TokenType,
};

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
        SessionError::Expired(_) => (
            AuthErrorCode::SessionExpired,
            "the session expired — sign in again".to_owned(),
        ),
        SessionError::Revoked => (
            AuthErrorCode::SessionRevoked,
            "the session was revoked".to_owned(),
        ),
        SessionError::SigningUnavailable => (
            AuthErrorCode::AuthFacilityUnavailable,
            "signing is unavailable on this instance (verify-only posture)".to_owned(),
        ),
        SessionError::Keys(what) => (
            AuthErrorCode::SessionStoreUnavailable,
            format!("token keys are misconfigured: {what}"),
        ),
        SessionError::Io(what) => (
            AuthErrorCode::SessionStoreUnavailable,
            format!("session storage is unavailable: {what}"),
        ),
        #[cfg(feature = "postgres")]
        SessionError::Db(what) => (
            AuthErrorCode::SessionStoreUnavailable,
            format!("session storage is unavailable: {what}"),
        ),
        SessionError::Other(what) => (
            AuthErrorCode::SessionStoreUnavailable,
            format!("session state is unavailable: {what}"),
        ),
    };
    AuthError::new(code, prose)
}

/// The session-check refusal → the vocabulary (the case a downstream BFF
/// hits most often: the session in this request is dead). A live session
/// maps to `None` — no refusal to answer.
pub fn session_check_error(check: &SessionCheck) -> Option<AuthError> {
    match check {
        SessionCheck::Live(_) => None,
        SessionCheck::Refused(reason) => {
            let code = match reason {
                SessionRefusal::Unknown | SessionRefusal::StaleGeneration => {
                    AuthErrorCode::SessionInvalid
                }
                SessionRefusal::Idle | SessionRefusal::Absolute => AuthErrorCode::SessionExpired,
                // SessionRefusal is #[non_exhaustive]: a future refusal
                // defaults to the invalid-session mapping rather than
                // breaking this crate's build.
                _ => AuthErrorCode::SessionInvalid,
            };
            Some(AuthError::new(
                code,
                "this session is no longer valid — sign in again".to_owned(),
            ))
        }
    }
}

// comment-gate-ok: A2's tests are inline #[cfg(test)] modules in this
// file (MUT:session-error-mapped, MUT:session-check-mapped,
// MUT:session-re-exports-live) — the crate has no separate tests/ dir.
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
                SessionError::Jwt(jsonwebtoken::errors::Error::from(
                    jsonwebtoken::errors::ErrorKind::InvalidToken,
                )),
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
                AuthErrorCode::AuthFacilityUnavailable,
                503,
            ),
            (
                SessionError::Keys("no key".into()),
                AuthErrorCode::SessionStoreUnavailable,
                500,
            ),
            (
                SessionError::Io(std::io::Error::other("disk")),
                AuthErrorCode::SessionStoreUnavailable,
                500,
            ),
            (
                SessionError::Other("odd".into()),
                AuthErrorCode::SessionStoreUnavailable,
                500,
            ),
            #[cfg(feature = "postgres")]
            (
                SessionError::Db(lacrymira::Error::NotFound),
                AuthErrorCode::SessionStoreUnavailable,
                500,
            ),
        ];
        for (err, code, status) in cases {
            let mapped = auth_error_for(&err);
            assert_eq!(mapped.code_path, code.path(), "{err:?}");
            assert_eq!(mapped.http_status, status, "{err:?}");
        }
    }

    /// MUT:session-check-mapped — every refusal maps to its code, a live
    /// session maps to NO error (R3-a2-r3: gutting the Refused branch to
    /// always-None kept the suite green — session death silently became
    /// "no error").
    #[test]
    fn session_check_refusals_map_and_live_maps_to_none() {
        assert_eq!(
            session_check_error(&SessionCheck::Live(test_session())),
            None
        );
        for (reason, code) in [
            (SessionRefusal::Unknown, AuthErrorCode::SessionInvalid),
            (SessionRefusal::Idle, AuthErrorCode::SessionExpired),
            (SessionRefusal::Absolute, AuthErrorCode::SessionExpired),
            (
                SessionRefusal::StaleGeneration,
                AuthErrorCode::SessionInvalid,
            ),
        ] {
            let mapped = session_check_error(&SessionCheck::Refused(reason));
            assert_eq!(
                mapped.map(|e| e.code_path),
                Some(code.path().to_owned()),
                "{reason:?}"
            );
        }
    }

    fn test_session() -> ServerSession {
        ServerSession {
            id: "test-session".to_owned(),
            subject: "test@example.test".to_owned(),
            created_at: chrono::Utc::now(),
            last_seen: chrono::Utc::now(),
            generation: 0,
            tokens: None,
        }
    }

    /// MUT:session-re-exports-live — the composition re-exports resolve
    /// and construct (a downstream's one-stop import actually works).
    #[test]
    fn the_re_exports_construct() {
        let store = InMemoryServerSessionStore::new();
        let _as_trait: &dyn ServerSessionStore = &store;
        let manager = TokenManager::new(kirino_session::SessionConfig::new(
            "a-test-signing-secret-of sufficient length for the HS256 profile",
        ));
        drop(manager);
        let _policy = CookiePolicy::strict();
        let _cookie: Option<SessionCookie> = None;
        let _tokens: Option<SessionTokens> = None;
        // CookieRefusal is a pass-through re-export (its mapping lands
        // with A6) — referenced so its deletion reddens this test.
        let _refused: Option<CookieRefusal> = None;
        drop(store);
    }
}
