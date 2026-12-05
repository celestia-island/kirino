//! A8: refresh-token rotation.
//!
//! `TokenManager::refresh_rotating` existed and had **zero consumers**
//! (`_ledger/auth-composition.md` A8). The piece every downstream has to
//! build around it is the policy: a refresh token is single-use, the old
//! one dies with the rotation, and a REPLAYED one is a revoked session —
//! not a fresh pair.
//!
//! Framework-free: the route that reads the cookie and calls this lands
//! with the extractor slice.

use kirino_session::{RefreshRevocationStore, SessionError, TokenManager, TokenPair};

use crate::error::{AuthError, AuthErrorCode};
use crate::session::auth_error_for;

/// The pair a rotation answers with.
pub type Rotated = TokenPair;

/// Rotate a refresh token into a fresh pair.
///
/// **The rotation is the revocation**: the presented refresh token's
/// session id is marked spent before the new pair is minted, so a second
/// presentation of the same token answers [`AuthErrorCode::SessionRevoked`]
/// — the replay signal — and never a second pair. That is the whole point
/// of a rotating scheme, and it is why the caller must not fall back to a
/// non-rotating refresh on this failure.
///
/// Every failure maps through [`auth_error_for`], so a token that will not
/// verify answers the same vocabulary the rest of the layer uses.
pub async fn rotate(
    manager: &TokenManager,
    revocations: &RefreshRevocationStore,
    refresh_token: &str,
) -> Result<Rotated, AuthError> {
    manager
        .refresh_rotating(refresh_token, revocations)
        .await
        .map_err(refresh_error)
}

/// Map a rotation failure to the vocabulary.
///
/// `Revoked` is the replay signal and keeps its own member; everything else
/// is the session mapping's answer. Weaker than `auth_error_for` on one
/// point, and deliberately: a refresh token that is merely EXPIRED is not
/// a credential the visitor can do anything with, so it answers the same
/// session-invalid code the rest of the layer uses rather than a
/// distinct "your refresh token aged out" that no UI acts on differently.
fn refresh_error(err: SessionError) -> AuthError {
    match err {
        SessionError::Revoked => AuthError::new(
            AuthErrorCode::SessionRevoked,
            "this refresh token was already used — sign in again".to_owned(),
        ),
        other => auth_error_for(&other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kirino_session::SessionConfig;

    fn manager() -> TokenManager {
        TokenManager::new(SessionConfig::new(
            "a-test-signing-secret-of sufficient length for the HS256 profile",
        ))
    }

    /// MUT:refresh-rotates — the first rotation answers a pair, and the
    /// SAME refresh token presented again is refused as revoked. That
    /// second half is the property the whole scheme exists for (R1-a8).
    #[tokio::test]
    async fn a_rotation_spends_the_token_it_used() {
        let manager = manager();
        let revocations = RefreshRevocationStore::new(86_400);
        let pair = manager
            .issue_pair(
                uuid::Uuid::nil(),
                "alice".to_owned(),
                vec!["member".to_owned()],
            )
            .expect("issue");

        let rotated = rotate(&manager, &revocations, &pair.refresh_token)
            .await
            .expect("first rotation");
        assert!(!rotated.access_token.is_empty());
        assert!(!rotated.refresh_token.is_empty());

        // Replay: the spent token is a revoked session, never a pair.
        let replay = rotate(&manager, &revocations, &pair.refresh_token).await;
        assert_eq!(
            replay.expect_err("a spent refresh token").code_path,
            "Auth.SessionRevoked"
        );
    }

    /// MUT:refresh-maps — a token that does not verify answers the session
    /// vocabulary, not a bare error.
    #[tokio::test]
    async fn an_unverifiable_token_answers_the_vocabulary() {
        let manager = manager();
        let revocations = RefreshRevocationStore::new(86_400);
        let err = rotate(&manager, &revocations, "not-a-token")
            .await
            .expect_err("garbage");
        assert!(err.code_path.starts_with("Auth."), "{}", err.code_path);
        assert!(!err.prose.is_empty());
    }
}
