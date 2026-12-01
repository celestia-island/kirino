//! `clientDataJSON` parsing and expectation checking (W3C L2 §5.8.1, L3 §5.8.1).
//!
//! The verifier owns parsing: callers hand over the raw bytes handed up by
//! the browser, and receive back exactly what the ceremony contract needs —
//! type, challenge, origin. Every expectation this module can decide is
//! decided here: cross-origin ceremonies are rejected, a `topOrigin` that
//! disagrees with the ceremony origin is rejected (an embedded frame may only
//! ride a top-level context of the same origin), and a `secureContext` the
//! browser positively reports as `false` is rejected. Token binding is parsed
//! nowhere: it is a SHA-256 of a value the RP never learns, so no policy can
//! be built on it.
//!
//! The L3 members are optional in this parser on purpose. `topOrigin` is
//! present only for a cross-origin-embedded ceremony, and `secureContext` is
//! only guaranteed from L3 browsers on; treating a missing member as a
//! rejection would break every L1-era client for no gain, so absence means
//! "not reported" and only a reported `false` is a rejection.

use anyhow::{anyhow, Result};
use serde::Deserialize;

/// The two ceremony types a relying party can receive.
pub const TYPE_CREATE: &str = "webauthn.create";
pub const TYPE_GET: &str = "webauthn.get";

/// Parsed `clientDataJSON`.
#[derive(Debug, Clone, Deserialize)]
pub struct ClientData {
    #[serde(rename = "type")]
    pub typ: String,
    pub challenge: String,
    pub origin: String,
    /// Browsers emit camelCase `crossOrigin`; without the rename serde's
    /// snake_case matching would silently default this to `false` and make
    /// the cross-origin rejection dead code on every real payload.
    #[serde(default, rename = "crossOrigin", alias = "cross_origin")]
    pub cross_origin: bool,
    /// Top-level origin of the ceremony (W3C L3 §5.8.1). Browsers emit it only
    /// for a ceremony embedded in a frame under a different origin; a
    /// same-origin ceremony omits it. The camelCase rename is load-bearing for
    /// the same reason as `crossOrigin` above — without it every real payload
    /// would read as `None` and the `topOrigin` check below would be dead code.
    #[serde(default, rename = "topOrigin", alias = "top_origin")]
    pub top_origin: Option<String>,
    /// Whether the ceremony ran in a secure context (W3C L3 §5.8.1, a required
    /// member from L3 on). `None` is a browser from before L3 that does not
    /// report it; the camelCase rename is again what keeps a real payload from
    /// parsing as `None` and silently skipping the check.
    #[serde(default, rename = "secureContext", alias = "secure_context")]
    pub secure_context: Option<bool>,
}

impl ClientData {
    /// Parse raw `clientDataJSON` bytes.
    ///
    /// # Errors
    ///
    /// Errors when the payload is not valid JSON or missing required fields.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(|e| anyhow!("invalid clientDataJSON: {e}"))
    }

    /// Enforce ceremony expectations: exact type match, challenge equality
    /// (decoded-byte compare, padding-tolerant), same-origin (ASCII
    /// case-insensitive per RFC 6454 serialization), no cross-origin flag, a
    /// `topOrigin` — when the browser reports one — equal to the ceremony
    /// origin, and no reported-insecure `secureContext`.
    ///
    /// # Errors
    ///
    /// Returns an error on any mismatched expectation.
    pub fn verify_expectations(
        &self,
        expected_type: &str,
        expected_challenge_b64: &str,
        allowed_origins: &[String],
    ) -> Result<()> {
        use super::challenge::base64url_decode;

        if self.typ != expected_type {
            return Err(anyhow!(
                "clientData type mismatch: expected {expected_type}, got {}",
                self.typ
            ));
        }
        // Byte-wise compare so unpadded/padded serializations of the same
        // challenge bytes both match; browsers emit unpadded per §4.2.
        let issued = base64url_decode(expected_challenge_b64)
            .map_err(|_| anyhow!("issued challenge is not valid base64url"))?;
        let presented = base64url_decode(&self.challenge)
            .map_err(|_| anyhow!("presented challenge is not valid base64url"))?;
        if !crate::utils::constant_time_eq(&issued, &presented) {
            return Err(anyhow!("clientData challenge mismatch"));
        }
        if self.cross_origin {
            return Err(anyhow!("cross_origin ceremonies are not accepted"));
        }
        // W3C L3: a top-level context the browser names must be this ceremony's
        // own origin — that is the only embedding an RP accepting no
        // cross-origin ceremony can allow. Compared under the same
        // ASCII-lowercase normalization as the allowlist below.
        if let Some(top_origin) = self.top_origin.as_deref() {
            if !top_origin.eq_ignore_ascii_case(&self.origin) {
                return Err(anyhow!(
                    "top_origin {top_origin:?} does not match ceremony origin {:?}",
                    self.origin
                ));
            }
        }
        // W3C L3: `secureContext` is a required member from L3 on, so the only
        // tolerant case is a browser too old to report it. A reported `false`
        // is a ceremony over a non-secure connection and is refused.
        if self.secure_context == Some(false) {
            return Err(anyhow!("secure_context is false; ceremony is not secure"));
        }
        // Origins serialize lowercase; normalize both sides to stay
        // forgiving of uppercase config entries (the values are public —
        // a non-constant-time compare is fine).
        let origin = self.origin.to_ascii_lowercase();
        if !allowed_origins
            .iter()
            .any(|o| o.to_ascii_lowercase() == origin)
        {
            return Err(anyhow!("origin {:?} not in allowlist", self.origin));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(challenge: &str, origin: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
        )
        .into_bytes()
    }

    #[test]
    fn parses_minimal_payload() {
        let cd = ClientData::parse(&sample("abc", "https://a.example")).unwrap();
        assert_eq!(cd.typ, "webauthn.create");
        assert_eq!(cd.challenge, "abc");
        assert_eq!(cd.origin, "https://a.example");
        assert!(!cd.cross_origin);
    }

    #[test]
    fn cross_origin_camel_case_is_deserialized() {
        // Regression: browsers emit camelCase `crossOrigin`; before the
        // serde rename this silently parsed as false and made the
        // cross-origin rejection dead code.
        let bytes = br#"{"type":"webauthn.get","challenge":"abc","origin":"https://a.example","crossOrigin":true}"#;
        let cd = ClientData::parse(bytes).unwrap();
        assert!(cd.cross_origin);
        let err = cd
            .verify_expectations(TYPE_GET, "abc", &["https://a.example".into()])
            .unwrap_err();
        assert!(format!("{err:#}").contains("cross_origin"));
    }

    #[test]
    fn rejects_type_mismatch() {
        let cd = ClientData::parse(&sample("abc", "https://a.example")).unwrap();
        assert!(cd
            .verify_expectations(TYPE_GET, "abc", &["https://a.example".into()])
            .is_err());
    }

    #[test]
    fn rejects_wrong_challenge() {
        let cd = ClientData::parse(&sample("abc", "https://a.example")).unwrap();
        assert!(cd
            .verify_expectations(TYPE_CREATE, "xyz", &["https://a.example".into()])
            .is_err());
    }

    #[test]
    fn rejects_unlisted_origin() {
        let cd = ClientData::parse(&sample("abc", "https://evil.example")).unwrap();
        assert!(cd
            .verify_expectations(TYPE_CREATE, "abc", &["https://a.example".into()])
            .is_err());
    }

    #[test]
    fn accepts_matching_expectations() {
        let cd = ClientData::parse(&sample("abc", "https://a.example")).unwrap();
        assert!(cd
            .verify_expectations(
                TYPE_CREATE,
                "abc",
                &["https://other.example".into(), "https://a.example".into()]
            )
            .is_ok());
    }

    #[test]
    fn l3_members_are_absent_from_a_l1_payload() {
        // The sample predates both L3 members: absence must read as "not
        // reported", not as a rejection — every L1 client sends this shape.
        let cd = ClientData::parse(&sample("abc", "https://a.example")).unwrap();
        assert!(cd.top_origin.is_none());
        assert!(cd.secure_context.is_none());
    }

    #[test]
    fn secure_context_false_is_deserialized_and_rejected() {
        // Regression, same class as `cross_origin_camel_case_is_deserialized`:
        // browsers emit camelCase `secureContext`; without the serde rename
        // this parses as `None` and the refusal below never fires.
        let bytes = br#"{"type":"webauthn.get","challenge":"abc","origin":"https://a.example","crossOrigin":false,"secureContext":false}"#;
        let cd = ClientData::parse(bytes).unwrap();
        assert_eq!(cd.secure_context, Some(false));
        let err = cd
            .verify_expectations(TYPE_GET, "abc", &["https://a.example".into()])
            .unwrap_err();
        assert!(format!("{err:#}").contains("secure_context"));
    }

    #[test]
    fn top_origin_foreign_is_rejected() {
        let bytes = br#"{"type":"webauthn.get","challenge":"abc","origin":"https://a.example","crossOrigin":false,"topOrigin":"https://evil.example","secureContext":true}"#;
        let cd = ClientData::parse(bytes).unwrap();
        assert_eq!(cd.top_origin.as_deref(), Some("https://evil.example"));
        let err = cd
            .verify_expectations(TYPE_GET, "abc", &["https://a.example".into()])
            .unwrap_err();
        assert!(format!("{err:#}").contains("top_origin"));
    }

    #[test]
    fn top_origin_equal_to_origin_is_accepted() {
        // A cross-origin-embedded ceremony whose top-level context is this
        // same origin is legal — the frame is embedded elsewhere, the top
        // frame is us — so only `crossOrigin` speaks to it.
        let bytes = br#"{"type":"webauthn.create","challenge":"abc","origin":"https://a.example","crossOrigin":false,"topOrigin":"https://A.Example","secureContext":true}"#;
        let cd = ClientData::parse(bytes).unwrap();
        assert!(cd
            .verify_expectations(TYPE_CREATE, "abc", &["https://a.example".into()])
            .is_ok());
    }

    #[test]
    fn top_origin_is_compared_with_the_origin_not_the_allowlist() {
        // `topOrigin` answers "who is the top-level context", so it is compared
        // with this ceremony's own origin — the allowlist is a separate axis
        // and carries other origins. Listing the evil top origin's own value
        // in the allowlist must not launder it.
        let bytes = br#"{"type":"webauthn.get","challenge":"abc","origin":"https://a.example","crossOrigin":false,"topOrigin":"https://evil.example","secureContext":true}"#;
        let cd = ClientData::parse(bytes).unwrap();
        let err = cd
            .verify_expectations(
                TYPE_GET,
                "abc",
                &["https://evil.example".into(), "https://a.example".into()],
            )
            .unwrap_err();
        assert!(format!("{err:#}").contains("top_origin"));
    }

    #[test]
    fn secure_context_true_and_absent_are_accepted() {
        // `Some(true)` and an L1 browser's `None` both pass; only a reported
        // `false` is refused (pinned by the test above).
        let bytes = br#"{"type":"webauthn.create","challenge":"abc","origin":"https://a.example","crossOrigin":false,"secureContext":true}"#;
        for payload in [
            bytes.as_slice(),
            sample("abc", "https://a.example").as_slice(),
        ] {
            let cd = ClientData::parse(payload).unwrap();
            assert!(cd
                .verify_expectations(TYPE_CREATE, "abc", &["https://a.example".into()])
                .is_ok());
        }
    }
}
