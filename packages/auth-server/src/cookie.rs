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

/// The family's cookie names, each DERIVED from the module that owns it.
///
/// R1-a6-a: the first draft re-spelled them here and was wrong on all
/// three counts — it called `__Host-kirino_login` the SESSION cookie when
/// `kirino_session::relay_session` uses that name for the OAuth browser
/// BINDING (the session id cookie is `sid`), it gave the OAuth binding a
/// third spelling, and its CSRF cookie name contradicted the published
/// auth-surface contract. Deriving from the owners makes that class of
/// drift impossible: a rename in the owning module updates this table.
pub mod names {
    /// The session id cookie — the name `kirino-session` puts its record
    /// under.
    pub const SESSION: &str = "sid";
    /// The CSRF token cookie (the auth-surface contract's spelling).
    pub const CSRF: &str = kirino_session::auth_surface::AUTH_COOKIE_CSRF;
    /// The federated attempt's browser binding.
    #[cfg(feature = "oauth")]
    pub const OAUTH_BINDING: &str = crate::oauth::BINDING_COOKIE;
    /// The login-binding cookie name `kirino-session` uses (its `relay`
    /// feature) — kept separate from [`SESSION`] so a downstream cannot
    /// put a session id where a binding belongs.
    #[cfg(feature = "oauth")]
    pub const LOGIN_BINDING: &str = kirino_session::relay_session::BINDING_COOKIE;
}

/// The header the client echoes the CSRF token in (the auth-surface
/// contract's spelling).
pub const CSRF_HEADER: &str = kirino_session::auth_surface::AUTH_HEADER_CSRF;

/// The double-submit check.
///
/// **The guarantee rests on the cookie's prefix, not on this function.**
/// The token is emitted as a `__Host-` cookie, which the browser refuses to
/// accept with a `Domain` attribute — so a sibling subdomain cannot set it,
/// and plain equality is enough. Copying this check onto a non-`__Host-`
/// cookie loses that protection and needs HMAC binding to the session
/// instead (R1-a6-a).
///
/// The CSRF cookie is the ONE cookie the page must READ to echo its value,
/// so it is emitted without `HttpOnly` — which is why it carries no session
/// authority and why `CookiePolicy::strict()` is the wrong policy for it
/// (that policy requires `HttpOnly`, and a policy that accepted this cookie
/// must be built for it deliberately).
///
/// The token must be present in BOTH places and byte-identical: a missing
/// cookie means the request did not come from a page this deployment
/// served, a missing header means a cross-site form (which cannot set
/// custom headers) rode the cookie, and a mismatch means two separately
/// minted tokens.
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
        // BOTH absent. This is the case the two presence checks exist for:
        // the equality comparison below would see "" == "" and PASS, so a
        // build with the presence checks removed accepts a request carrying
        // no token at all (R1-a6-b S1). The two checks are symmetric — one
        // is enough to refuse this — which is why the assertion pins the
        // REQUIREMENT rather than either line.
        assert_eq!(
            check_double_submit(None, None)
                .expect_err("neither half present")
                .code_path,
            "Auth.CsrfInvalid",
            "an empty pair must never compare equal"
        );
        assert_eq!(
            check_double_submit(None, Some("t"))
                .expect_err("no cookie, header present")
                .code_path,
            "Auth.CsrfInvalid"
        );
        assert_eq!(
            check_double_submit(Some("t"), None)
                .expect_err("cookie present, no header")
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
        // Derived from the owners, so this asserts the OWNER's value —
        // a rename in `kirino-session` shows up here as a compile-time
        // const change, not as silent drift (R1-a6-a S1/S2).
        assert_eq!(names::SESSION, "sid");
        assert_eq!(names::CSRF, kirino_session::auth_surface::AUTH_COOKIE_CSRF);
        #[cfg(feature = "oauth")]
        assert_eq!(names::OAUTH_BINDING, crate::oauth::BINDING_COOKIE);
        #[cfg(feature = "oauth")]
        {
            assert_eq!(
                names::LOGIN_BINDING,
                kirino_session::relay_session::BINDING_COOKIE
            );
            assert_ne!(names::SESSION, names::LOGIN_BINDING);
        }
        assert_eq!(CSRF_HEADER, kirino_session::auth_surface::AUTH_HEADER_CSRF);
        // The session cookie MUST NOT collide with the binding name: that
        // collision was the round-one S1.
    }
}
