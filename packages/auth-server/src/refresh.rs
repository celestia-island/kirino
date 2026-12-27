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

use crate::{
    error::{AuthError, AuthErrorCode},
    session::auth_error_for,
};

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
/// `Revoked` is the replay signal and keeps its own member — an audit sink
/// reads that, and the client must NOT fall back to a non-rotating refresh.
/// Every other variant is the session mapping's own answer, unchanged: an
/// expired refresh token answers `SessionExpired` (pinned, including the
/// verify-leeway grace — the fixture is a day stale), an unverifiable one
/// `SessionInvalid`, an infrastructure failure `SessionStoreUnavailable`.
/// This function adds nothing to the vocabulary; it only names the replay.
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

    /// MUT:refresh-expiry — an EXPIRED refresh token answers its own member,
    /// not the generic invalid one (R2-a8 S3: the Expired→SessionInvalid
    /// swap survived because garbage never reaches that arm — garbage is a
    /// signature failure, while an expiry needs a signed-but-stale token).
    #[tokio::test]
    async fn an_expired_token_answers_its_own_member() {
        let manager = manager();
        let revocations = RefreshRevocationStore::new(86_400);
        let now = chrono::Utc::now().timestamp() as usize;
        let claims = kirino_session::TokenClaims {
            sub: uuid::Uuid::nil().to_string(),
            username: "alice".to_owned(),
            token_type: kirino_session::TokenType::Refresh,
            iat: now - 90_000,
            exp: now - 86_400,
            iss: "kirino".to_owned(),
            jti: "expired-1".to_owned(),
            sid: Some("sid-expired".to_owned()),
            roles: vec!["member".to_owned()],
            user_id: Some(uuid::Uuid::nil().to_string()),
            tenant_id: None,
            relay_id: None,
            workspace_id: None,
            aud: None,
            permissions: Vec::new(),
            // The fixture is an expired refresh token: it is here to be
            // refused for its clock, so it records no login proof. A real
            // refreshed pair inherits the presented token's `amr`, and
            // `manager::tests` pins that separately.
            amr: Vec::new(),
            // Likewise no client: this fixture predates the attribution
            // dimension and exists to be refused for its clock alone.
            client_id: None,
        };
        let token = manager.sign(&claims).expect("sign an expired token");
        let err = rotate(&manager, &revocations, &token)
            .await
            .expect_err("expired");
        assert_eq!(err.code_path, "Auth.SessionExpired");
    }

    /// MUT:refresh-maps — a token that does not verify answers the session
    /// vocabulary the rest of the layer uses, and a REPLAY answers the
    /// revoked member with its OWN prose (an audit sink reads that), not
    /// the generic invalid-session line (R1-a8-a S2/S3: the passthrough
    /// and the revoked prose both survived a flattening mutation).
    #[tokio::test]
    async fn an_unverifiable_token_answers_the_vocabulary() {
        let manager = manager();
        let revocations = RefreshRevocationStore::new(86_400);
        let err = rotate(&manager, &revocations, "not-a-token")
            .await
            .expect_err("garbage");
        // The exact member, not merely an "Auth.*" prefix: a garbage token
        // is the invalid-session member this layer already speaks.
        assert_eq!(err.code_path, "Auth.SessionInvalid");
        assert!(!err.prose.is_empty());

        // And the replay's prose names the replay.
        let pair = manager
            .issue_pair(
                uuid::Uuid::nil(),
                "alice".to_owned(),
                vec!["member".to_owned()],
            )
            .expect("issue");
        let _ = rotate(&manager, &revocations, &pair.refresh_token)
            .await
            .expect("first rotation");
        let replay = rotate(&manager, &revocations, &pair.refresh_token)
            .await
            .expect_err("replay");
        assert_eq!(replay.code_path, "Auth.SessionRevoked");
        assert_eq!(
            replay.prose, "this refresh token was already used — sign in again",
            "the replay prose an audit sink reads"
        );
    }
}
