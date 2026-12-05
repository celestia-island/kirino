//! A6: cookie policy and the double-submit CSRF guard.
//!
//! Two things every downstream re-implemented:
//!
//! * the **cookie names** (the family spells the session, the CSRF token and
//!   the OAuth binding in three places — this module is the one table), and
//! * the **double-submit guard**: a state-changing request must carry the
//!   CSRF token in BOTH a cookie and a request header, and the two must
//!   match. That is a kirino implementation now, not a chest mirror.
//!
//! The policy itself ([`CookiePolicy`]) stays in `kirino-session` — it is
//! emitted by the session layer that owns the cookie — and is re-exported
//! here so a downstream imports one crate.
//!
//! Framework-free: the extractor that feeds these functions rides a later
//! slice.

pub use kirino_session::server_session::{CookiePolicy, CookieRefusal, SessionCookie};

use crate::error::{AuthError, AuthErrorCode};

/// The family's cookie names, in one place.
///
/// R1-a5 noted three spellings for one concept (`kirino_oauth_binding` here,
/// `__Host-kirino_login` in `kirino-session`, `oauth_binding` in chest).
/// This table is the authority for what a kirino deployment emits; a
/// deployment that must keep an older name maps it at its own boundary.
pub mod names {
    /// The session cookie. `__Host-` prefixed: the browser then refuses a
    /// `Domain` attribute and a non-`/` path, which is the policy's own
    /// shape — the prefix makes the browser enforce what the server
    /// already requires.
    pub const SESSION: &str = "__Host-kirino_login";
    /// The CSRF token cookie (double-submit: the page reads it, the client
    /// echoes it in [`CSRF_HEADER`]).
    pub const CSRF: &str = "__Host-kirino_csrf";
    /// The federated attempt's browser binding.
    pub const OAUTH_BINDING: &str = "__Host-kirino_oauth_binding";
}

/// The header the client echoes the CSRF token in. The family's spelling;
/// the double-submit check is what makes it worth anything.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// The double-submit check.
///
/// The token must be present in BOTH places and byte-identical. A missing
/// cookie means the request did not come from a page this deployment
/// served; a missing header means a cross-site form (which cannot set
/// custom headers) tried to ride the cookie; a mismatch means the two were
/// minted separately.
///
/// `same_site` narrowing is NOT enough on its own (a `Lax` cookie rides a
/// top-level GET navigation), which is why the double submit exists.
pub fn check_double_submit(
    cookie_token: Option<&str>,
    header_token: Option<&str>,
) -> Result<(), AuthError> {
    let refused = || {
        AuthError::new(
            AuthErrorCode::CsrfInvalid,
            "this request did not carry a matching CSRF token",
        )
    };
    let cookie = cookie_token.filter(|t| !t.is_empty()).ok_or_else(refused)?;
    let header = header_token.filter(|t| !t.is_empty()).ok_or_else(refused)?;
    // Constant-time-ish comparison is unnecessary here (both values are
    // attacker-visible), but the byte-for-byte rule is not: a prefix match
    // would let a truncated token through.
    if cookie != header {
        return Err(refused());
    }
    Ok(())
}

/// Whether a method needs the double-submit guard. A safe method changes
/// nothing, so it is exempt; everything else (including an unknown future
/// verb) is guarded — fail closed.
pub fn method_needs_csrf(method: &str) -> bool {
    !matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS" | "TRACE"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MUT:csrf-double-submit — both halves must be present and identical.
    #[test]
    fn the_double_submit_needs_both_halves() {
        assert_eq!(check_double_submit(Some("t"), Some("t")), Ok(()));
        // Missing either half is a refusal.
        assert_eq!(
            check_double_submit(None, Some("t"))
                .expect_err("no cookie")
                .code_path,
            "Auth.CsrfInvalid"
        );
        assert_eq!(
            check_double_submit(Some("t"), None)
                .expect_err("no header")
                .code_path,
            "Auth.CsrfInvalid"
        );
        // Empty is absent.
        assert!(check_double_submit(Some(""), Some("")).is_err());
        // A prefix is not a match.
        assert!(check_double_submit(Some("token"), Some("tok")).is_err());
        assert!(check_double_submit(Some("tok"), Some("token")).is_err());
    }

    /// MUT:csrf-method-guard — a state-changing verb needs the guard, an
    /// unknown verb fails closed, and a safe verb does not.
    #[test]
    fn only_safe_methods_are_exempt() {
        for safe in ["GET", "get", "HEAD", "OPTIONS", "TRACE"] {
            assert!(!method_needs_csrf(safe), "{safe}");
        }
        for guarded in ["POST", "post", "PUT", "PATCH", "DELETE", "PURGE"] {
            assert!(method_needs_csrf(guarded), "{guarded}");
        }
    }

    /// MUT:cookie-names-pinned — the three names are a cross-service
    /// contract; the `__Host-` prefix is what makes the browser enforce
    /// the policy's own rules.
    #[test]
    fn the_cookie_names_are_pinned_and_host_prefixed() {
        assert_eq!(names::SESSION, "__Host-kirino_login");
        assert_eq!(names::CSRF, "__Host-kirino_csrf");
        assert_eq!(names::OAUTH_BINDING, "__Host-kirino_oauth_binding");
        assert_eq!(CSRF_HEADER, "x-csrf-token");
        for name in [names::SESSION, names::CSRF, names::OAUTH_BINDING] {
            assert!(name.starts_with("__Host-"), "{name}");
        }
    }
}
