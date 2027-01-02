#[cfg(feature = "axum")]
pub mod axum;

#[cfg(feature = "actix")]
pub mod actix;

/// Classify a verification failure into an HTTP-facing rejection reason.
#[cfg(any(feature = "axum", feature = "actix"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyRejection {
    Expired,
    Invalid,
}

#[cfg(any(feature = "axum", feature = "actix"))]
pub(crate) fn classify_verify_error(err: &crate::SessionError) -> VerifyRejection {
    match err {
        crate::SessionError::Expired(_) => VerifyRejection::Expired,
        _ => VerifyRejection::Invalid,
    }
}

/// Parse an `Authorization` header value as a Bearer token.
///
/// RFC 6750 §2.1: the auth-scheme is case-insensitive, so `bearer`,
/// `BEARER` and `Bearer` all name the same scheme — a scheme spelled in
/// another case is a Bearer credential, not a missing one. Returns the
/// token (leading whitespace trimmed); `None` for any other scheme.
///
/// Gated on the web frameworks because they are the only callers: with
/// neither `axum` nor `actix` enabled the function would be dead code, and
/// the crate denies warnings.
#[cfg(any(feature = "axum", feature = "actix"))]
pub(crate) fn bearer_token(header_value: &str) -> Option<&str> {
    let (scheme, token) = header_value.split_once(' ')?;
    let token = token.trim_start();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// Extract the first non-empty cookie value matching `name` from a `Cookie`
/// header value.
///
/// Splits on `;`, strips optional whitespace around each pair, splits on the
/// first `=` so cookie values containing `=` stay intact, and skips empty
/// values so an empty leading pair cannot shadow a populated one later in the
/// header.
#[cfg(feature = "axum")]
pub(crate) fn cookie_value<'a>(header_value: &'a str, name: &str) -> Option<&'a str> {
    header_value.split(';').find_map(|pair| {
        let trimmed = pair.trim();
        let (cookie_name, value) = trimmed.split_once('=')?;
        if cookie_name.trim() != name {
            return None;
        }
        let value = value.trim();
        (!value.is_empty()).then_some(value)
    })
}

/// Extract the first non-empty query parameter value matching `name` from a
/// raw URI query string (without the leading `?`).
///
/// Skips empty values (`name=`) so an empty leading parameter cannot shadow a
/// populated fallback source or a populated parameter later in the query.
#[cfg(feature = "axum")]
pub(crate) fn query_value<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        if key != name {
            return None;
        }
        let value = value.trim();
        (!value.is_empty()).then_some(value)
    })
}

#[cfg(all(test, any(feature = "axum", feature = "actix")))]
mod tests {
    use super::{bearer_token, classify_verify_error, VerifyRejection};
    use crate::{SessionConfig, SessionError, TokenClaims, TokenManager, TokenType};

    #[test]
    fn scheme_is_case_insensitive() {
        assert_eq!(bearer_token("Bearer abc"), Some("abc"));
        assert_eq!(bearer_token("bearer abc"), Some("abc"));
        assert_eq!(bearer_token("BEARER abc"), Some("abc"));
        assert_eq!(bearer_token("bEaReR abc"), Some("abc"));
    }

    #[test]
    fn other_schemes_and_garbage_are_refused() {
        assert_eq!(bearer_token("Basic abc"), None);
        assert_eq!(bearer_token("Bearer"), None);
        assert_eq!(bearer_token("Bearer   "), None);
        assert_eq!(bearer_token(""), None);
    }

    #[test]
    fn token_keeps_inner_spacing() {
        // A JWT never contains spaces; trimming only the leading run keeps
        // the parse honest about anything else.
        assert_eq!(bearer_token("Bearer  a b"), Some("a b"));
    }

    #[test]
    fn classify_verify_error_distinguishes_expired_from_other_errors() {
        let manager = TokenManager::new(SessionConfig::new(
            "test-secret-that-is-at-least-32-bytes-long",
        ));
        let expired_claims = TokenClaims {
            sub: uuid::Uuid::nil().to_string(),
            username: "alice".to_owned(),
            token_type: TokenType::Access,
            iat: 1_000,
            exp: 1_001,
            iss: "kirino".to_owned(),
            jti: "expired-jti".to_owned(),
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
        let expired_token = manager.sign(&expired_claims).expect("sign expired token");
        let expired_err = manager.verify(&expired_token).expect_err("must be expired");
        assert_eq!(
            classify_verify_error(&expired_err),
            VerifyRejection::Expired
        );

        let invalid_err = manager.verify("not-a-jwt").expect_err("must be invalid");
        assert_eq!(
            classify_verify_error(&invalid_err),
            VerifyRejection::Invalid
        );
        assert_eq!(
            classify_verify_error(&SessionError::Revoked),
            VerifyRejection::Invalid
        );
        assert_eq!(
            classify_verify_error(&SessionError::InvalidToken("bad".to_owned())),
            VerifyRejection::Invalid
        );
    }

    #[cfg(feature = "axum")]
    #[test]
    fn cookie_value_handles_multiple_cookies_equals_and_empty_pairs() {
        use super::cookie_value;
        assert_eq!(
            cookie_value("other=1; wsat=tok123; z=2", "wsat"),
            Some("tok123")
        );
        assert_eq!(cookie_value("wsat_old=tok; my_wsat=tok2", "wsat"), None);
        assert_eq!(cookie_value("wsat = tok123 ", "wsat"), Some("tok123"));
        // Empty leading pair must not shadow a later populated pair.
        assert_eq!(cookie_value("wsat=; wsat=tok123", "wsat"), Some("tok123"));
        assert_eq!(cookie_value("wsat=  ; wsat=tok123", "wsat"), Some("tok123"));
        assert_eq!(cookie_value("wsat=", "wsat"), None);
        assert_eq!(cookie_value("wsat=   ", "wsat"), None);
        assert_eq!(cookie_value("wsat", "wsat"), None);
        assert_eq!(cookie_value("", "wsat"), None);
        // Values containing '=' (e.g. base64 padding) stay intact.
        assert_eq!(cookie_value("wsat=abc==", "wsat"), Some("abc=="));
    }

    #[cfg(feature = "axum")]
    #[test]
    fn query_value_handles_multiple_params_and_empty_values() {
        use super::query_value;
        assert_eq!(query_value("a=1&token=tok123&b=2", "token"), Some("tok123"));
        assert_eq!(query_value("token_old=tok&mytoken=tok2", "token"), None);
        // Empty leading param must not shadow a later populated param.
        assert_eq!(query_value("token=&token=tok123", "token"), Some("tok123"));
        assert_eq!(
            query_value("token=  &token=tok123", "token"),
            Some("tok123")
        );
        assert_eq!(query_value("token=", "token"), None);
        assert_eq!(query_value("token=   ", "token"), None);
        assert_eq!(query_value("token", "token"), None);
        assert_eq!(query_value("", "token"), None);
        assert_eq!(query_value("token=abc==", "token"), Some("abc=="));
    }
}
