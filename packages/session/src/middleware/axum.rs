use std::sync::Arc;

use axum::{
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
    Extension,
};

use crate::{
    middleware::{bearer_token, classify_verify_error, cookie_value, query_value, VerifyRejection},
    TokenClaims, TokenManager,
};

// ── Simple extractor (Bearer header, backward-compat) ──────────────

/// JWT claims extractor — reads `Authorization: Bearer <token>`.
pub struct JwtClaims {
    pub claims: TokenClaims,
}

impl<S> FromRequestParts<S> for JwtClaims
where
    S: Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let Extension(manager): Extension<Arc<TokenManager>> =
            Extension::from_request_parts(parts, _state)
                .await
                .map_err(|_| AuthRejection::MissingManager)?;

        let token = extract_bearer(parts).ok_or(AuthRejection::MissingHeader)?;
        verify_for_axum(&manager, token).map(|claims| JwtClaims { claims })
    }
}

// ── Multi-source extractor ─────────────────────────────────────────

/// Token source for [`MultiJwt`].
#[derive(Clone)]
pub enum AuthSource {
    /// `Authorization: Bearer <token>` header.
    Bearer,
    /// Cookie value of the named cookie.
    Cookie(String),
    /// Query parameter value of the named param.
    Query(String),
}

/// Configuration for [`MultiJwt`].  Inject with
/// `axum::Extension(MultiJwtConfig { ... })`.
#[derive(Clone)]
pub struct MultiJwtConfig {
    /// Sources tried in declaration order.  The first source that yields
    /// a non-empty token string wins.
    pub sources: Vec<AuthSource>,
}

/// Multi-source JWT claims extractor.
///
/// ```ignore
/// let app = Router::new()
///     .route("/api", get(handler))
///     .layer(Extension(Arc::new(TokenManager::new(config))))
///     .layer(Extension(MultiJwtConfig {
///         sources: vec![
///             AuthSource::Bearer,
///             AuthSource::Cookie("wsat".into()),
///             AuthSource::Query("token".into()),
///         ],
///     }));
///
/// async fn handler(claims: MultiJwt) -> String {
///     format!("Hello, {}", claims.claims.username)
/// }
/// ```
pub struct MultiJwt {
    pub claims: TokenClaims,
}

impl<S> FromRequestParts<S> for MultiJwt
where
    S: Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Extension(manager): Extension<Arc<TokenManager>> =
            Extension::from_request_parts(parts, state)
                .await
                .map_err(|_| AuthRejection::MissingManager)?;

        let Extension(config): Extension<MultiJwtConfig> =
            Extension::from_request_parts(parts, state)
                .await
                .map_err(|_| AuthRejection::MissingManager)?;

        let token = config
            .sources
            .iter()
            .find_map(|s| extract_token(s, parts))
            .ok_or(AuthRejection::MissingHeader)?;

        verify_for_axum(&manager, &token).map(|claims| MultiJwt { claims })
    }
}

fn extract_bearer(parts: &Parts) -> Option<&str> {
    parts
        .headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(bearer_token)
}

fn verify_for_axum(manager: &TokenManager, token: &str) -> Result<TokenClaims, AuthRejection> {
    manager
        .verify(token)
        .map_err(|e| match classify_verify_error(&e) {
            VerifyRejection::Expired => AuthRejection::Expired,
            VerifyRejection::Invalid => AuthRejection::Invalid,
        })
}

fn extract_token(source: &AuthSource, parts: &Parts) -> Option<String> {
    match source {
        AuthSource::Bearer => extract_bearer(parts).map(str::to_owned),
        AuthSource::Cookie(name) => parts
            .headers
            .get("Cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| cookie_value(raw, name))
            .map(str::to_owned),
        AuthSource::Query(name) => parts
            .uri
            .query()
            .and_then(|query| query_value(query, name))
            .map(str::to_owned),
    }
}

// ── Layer helpers ──────────────────────────────────────────────────

/// Put `Arc<TokenManager>` into request extensions.
/// Equivalent to `.layer(Extension(Arc::new(manager)))`.
pub fn layer(manager: TokenManager) -> Arc<TokenManager> {
    Arc::new(manager)
}

// ── Rejection ──────────────────────────────────────────────────────

#[derive(Debug)]
pub enum AuthRejection {
    MissingHeader,
    InvalidFormat,
    Invalid,
    Expired,
    MissingManager,
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            Self::MissingHeader => (StatusCode::UNAUTHORIZED, "missing credentials"),
            Self::InvalidFormat => (StatusCode::UNAUTHORIZED, "invalid credential format"),
            Self::Invalid => (StatusCode::UNAUTHORIZED, "invalid token"),
            Self::Expired => (StatusCode::UNAUTHORIZED, "token expired"),
            Self::MissingManager => (StatusCode::INTERNAL_SERVER_ERROR, "auth not configured"),
        };
        (status, msg).into_response()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::{Request, StatusCode};
    use uuid::Uuid;

    use super::*;
    use crate::{SessionConfig, TokenClaims, TokenManager, TokenType};

    fn test_manager() -> Arc<TokenManager> {
        Arc::new(TokenManager::new(SessionConfig::new(
            "test-secret-that-is-at-least-32-bytes-long",
        )))
    }

    fn sign_access(manager: &TokenManager, username: &str) -> String {
        let claims = TokenClaims::new(
            Uuid::now_v7(),
            username.to_owned(),
            TokenType::Access,
            300,
            "kirino",
        );
        manager.sign(&claims).expect("sign access token")
    }

    fn sign_expired(manager: &TokenManager, username: &str) -> String {
        let claims = TokenClaims {
            sub: Uuid::now_v7().to_string(),
            username: username.to_owned(),
            token_type: TokenType::Access,
            iat: 1_000,
            exp: 1_001,
            iss: "kirino".to_owned(),
            jti: Uuid::now_v7().to_string(),
            sid: None,
            roles: Vec::new(),
            user_id: None,
            tenant_id: None,
            relay_id: None,
            workspace_id: None,
            aud: None,
            permissions: Vec::new(),
            amr: Vec::new(),
            client_id: None,
        };
        manager.sign(&claims).expect("sign expired token")
    }

    fn parts_for(req: Request<()>) -> Parts {
        req.into_parts().0
    }

    #[tokio::test]
    async fn jwt_claims_accepts_valid_bearer_case_insensitively() {
        let manager = test_manager();
        let token = sign_access(&manager, "alice");
        let mut parts = parts_for(
            Request::builder()
                .header("Authorization", format!("bEaReR {token}"))
                .body(())
                .unwrap(),
        );
        parts.extensions.insert(Arc::clone(&manager));

        let extracted = JwtClaims::from_request_parts(&mut parts, &())
            .await
            .expect("valid bearer must succeed");
        assert_eq!(extracted.claims.username, "alice");
    }

    #[tokio::test]
    async fn jwt_claims_rejects_missing_manager_header_expired_and_invalid() {
        let manager = test_manager();

        let mut no_manager = parts_for(Request::builder().body(()).unwrap());
        let err = JwtClaims::from_request_parts(&mut no_manager, &())
            .await
            .err()
            .expect("missing manager must fail");
        assert!(matches!(err, AuthRejection::MissingManager));
        assert_eq!(
            err.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );

        let mut no_header = parts_for(Request::builder().body(()).unwrap());
        no_header.extensions.insert(Arc::clone(&manager));
        let err = JwtClaims::from_request_parts(&mut no_header, &())
            .await
            .err()
            .expect("missing header must fail");
        assert!(matches!(err, AuthRejection::MissingHeader));
        assert_eq!(err.into_response().status(), StatusCode::UNAUTHORIZED);

        let mut basic = parts_for(
            Request::builder()
                .header("Authorization", "Basic dXNlcjpwYXNz")
                .body(())
                .unwrap(),
        );
        basic.extensions.insert(Arc::clone(&manager));
        let err = JwtClaims::from_request_parts(&mut basic, &())
            .await
            .err()
            .expect("Basic scheme must fail");
        assert!(matches!(err, AuthRejection::MissingHeader));

        let expired = sign_expired(&manager, "alice");
        let mut expired_parts = parts_for(
            Request::builder()
                .header("Authorization", format!("Bearer {expired}"))
                .body(())
                .unwrap(),
        );
        expired_parts.extensions.insert(Arc::clone(&manager));
        let err = JwtClaims::from_request_parts(&mut expired_parts, &())
            .await
            .err()
            .expect("expired token must fail");
        assert!(matches!(err, AuthRejection::Expired));
        assert_eq!(err.into_response().status(), StatusCode::UNAUTHORIZED);

        let mut invalid_parts = parts_for(
            Request::builder()
                .header("Authorization", "Bearer not-a-valid-jwt")
                .body(())
                .unwrap(),
        );
        invalid_parts.extensions.insert(Arc::clone(&manager));
        let err = JwtClaims::from_request_parts(&mut invalid_parts, &())
            .await
            .err()
            .expect("invalid token must fail");
        assert!(matches!(err, AuthRejection::Invalid));
        assert_eq!(err.into_response().status(), StatusCode::UNAUTHORIZED);
    }

    /// MUT:multi-jwt-empty-cookie-fallback — an empty leading cookie pair must
    /// not shadow a populated cookie later in the header or a fallback source.
    #[tokio::test]
    async fn multi_jwt_skips_empty_cookie_and_uses_populated_value_or_fallback() {
        let manager = test_manager();
        let token = sign_access(&manager, "bob");
        let config = MultiJwtConfig {
            sources: vec![
                AuthSource::Bearer,
                AuthSource::Cookie("wsat".into()),
                AuthSource::Query("token".into()),
            ],
        };

        let mut same_header = parts_for(
            Request::builder()
                .header("Cookie", format!("wsat=; wsat={token}"))
                .body(())
                .unwrap(),
        );
        same_header.extensions.insert(Arc::clone(&manager));
        same_header.extensions.insert(config.clone());
        let extracted = MultiJwt::from_request_parts(&mut same_header, &())
            .await
            .expect("empty leading cookie must not shadow populated cookie");
        assert_eq!(extracted.claims.username, "bob");

        let mut fallthrough = parts_for(
            Request::builder()
                .header("Cookie", "wsat=; other=1")
                .uri(format!("/ws?token={token}"))
                .body(())
                .unwrap(),
        );
        fallthrough.extensions.insert(Arc::clone(&manager));
        fallthrough.extensions.insert(config);
        let extracted = MultiJwt::from_request_parts(&mut fallthrough, &())
            .await
            .expect("empty cookie must fall through to query source");
        assert_eq!(extracted.claims.username, "bob");
    }

    /// MUT:multi-jwt-empty-query-fallback — an empty leading query parameter
    /// must not shadow a later populated parameter or yield AuthRejection::Invalid.
    #[tokio::test]
    async fn multi_jwt_skips_empty_query_and_uses_populated_value_or_fallback() {
        let manager = test_manager();
        let token = sign_access(&manager, "carol");

        let mut same_query = parts_for(
            Request::builder()
                .uri(format!("/ws?token=&token={token}"))
                .body(())
                .unwrap(),
        );
        same_query.extensions.insert(Arc::clone(&manager));
        same_query.extensions.insert(MultiJwtConfig {
            sources: vec![AuthSource::Query("token".into())],
        });
        let extracted = MultiJwt::from_request_parts(&mut same_query, &())
            .await
            .expect("empty leading query param must not shadow populated one");
        assert_eq!(extracted.claims.username, "carol");

        let mut fallthrough = parts_for(
            Request::builder()
                .header("Cookie", format!("wsat={token}"))
                .uri("/ws?token=")
                .body(())
                .unwrap(),
        );
        fallthrough.extensions.insert(Arc::clone(&manager));
        fallthrough.extensions.insert(MultiJwtConfig {
            sources: vec![
                AuthSource::Query("token".into()),
                AuthSource::Cookie("wsat".into()),
            ],
        });
        let extracted = MultiJwt::from_request_parts(&mut fallthrough, &())
            .await
            .expect("empty query must fall through to cookie source");
        assert_eq!(extracted.claims.username, "carol");
    }

    /// MUT:multi-jwt-missing-config — missing MultiJwtConfig or absent
    /// credentials report MissingManager / MissingHeader respectively.
    #[tokio::test]
    async fn multi_jwt_rejects_missing_config_and_missing_sources() {
        let manager = test_manager();

        let mut no_config = parts_for(Request::builder().body(()).unwrap());
        no_config.extensions.insert(Arc::clone(&manager));
        let err = MultiJwt::from_request_parts(&mut no_config, &())
            .await
            .err()
            .expect("missing MultiJwtConfig must fail");
        assert!(matches!(err, AuthRejection::MissingManager));

        let mut none_present = parts_for(
            Request::builder()
                .header("Cookie", "wsat=")
                .uri("/ws?token=")
                .body(())
                .unwrap(),
        );
        none_present.extensions.insert(Arc::clone(&manager));
        none_present.extensions.insert(MultiJwtConfig {
            sources: vec![
                AuthSource::Cookie("wsat".into()),
                AuthSource::Query("token".into()),
            ],
        });
        let err = MultiJwt::from_request_parts(&mut none_present, &())
            .await
            .err()
            .expect("all-empty sources must report MissingHeader");
        assert!(matches!(err, AuthRejection::MissingHeader));
    }

    #[tokio::test]
    async fn auth_rejection_response_status_and_body_match_variants() {
        use axum::body::to_bytes;

        let cases = [
            (
                AuthRejection::MissingHeader,
                StatusCode::UNAUTHORIZED,
                "missing credentials",
            ),
            (
                AuthRejection::InvalidFormat,
                StatusCode::UNAUTHORIZED,
                "invalid credential format",
            ),
            (
                AuthRejection::Invalid,
                StatusCode::UNAUTHORIZED,
                "invalid token",
            ),
            (
                AuthRejection::Expired,
                StatusCode::UNAUTHORIZED,
                "token expired",
            ),
            (
                AuthRejection::MissingManager,
                StatusCode::INTERNAL_SERVER_ERROR,
                "auth not configured",
            ),
        ];
        for (rejection, expected_status, expected_body) in cases {
            let resp = rejection.into_response();
            assert_eq!(resp.status(), expected_status, "{expected_body}");
            let body = to_bytes(resp.into_body(), 1024).await.unwrap();
            assert_eq!(body.as_ref(), expected_body.as_bytes());
        }
    }
}
