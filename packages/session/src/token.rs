use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TokenType {
    Access,
    Refresh,
}

/// Claims embedded in JWT tokens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenClaims {
    /// JWT `sub` — the **user's UUID** (string form) for tokens minted by
    /// this crate.
    ///
    /// Cross-crate divergence: the root crate's
    /// `kirino::auth::credential::basic::Claims` binds `sub` to the
    /// **username** (with the UUID in its `user_id` field). Never copy `sub`
    /// verbatim between the two claim sets — map through
    /// [`TokenClaims::sub_uuid`] / [`TokenClaims::sub_username`] instead.
    /// Sibling services minting their own `TokenClaims` may bind `sub` to
    /// non-user subjects (e.g. device serials for bootstrap tokens).
    pub sub: String,
    /// Username of the authenticated user (distinct from `sub`, which
    /// carries the user UUID).
    pub username: String,
    /// Token type.
    pub token_type: TokenType,
    /// Issued at (Unix timestamp).
    pub iat: usize,
    /// Expiration (Unix timestamp).
    pub exp: usize,
    /// Issuer.
    pub iss: String,
    /// JWT ID (unique per token).
    pub jti: String,
    /// Session ID for tracking/revocation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// User roles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Auxiliary user ID (backward compat — redundant with sub).
    ///
    /// Removal target: drop in 0.8 once downstream readers migrate to
    /// [`TokenClaims::sub_uuid`] (`sub` already carries the same UUID).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Tenant ID for multi-tenant deployments.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Cross-auth relay ID (UUIDv7, permanent).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_id: Option<String>,
    /// Workspace scope (RBAC partitioning): when set, the session is
    /// scoped to this workspace and permission resolution should use it
    /// as the workspace context. Absent = the session is workspace-
    /// agnostic (permissions resolve against unscoped grants only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Permissions carried in the token for authorization.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    /// Audience (who the token is intended for).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// Authentication methods references — the [`RFC 8176`] `amr` claim: how
    /// the subject proved itself when this session was granted (`pwd`,
    /// `otp`, `fido`, `client_credentials`, …).
    ///
    /// A host that gates privilege on the *kind* of proof (MAC clearance in
    /// the security-label model: a one-factor session is not a two-factor
    /// one) reads this claim instead of re-deriving it from a user store it
    /// may not own. The values are the names the login pipeline already
    /// writes into [`kirino::auth::mfa::Factor::amr`] and
    /// [`kirino::auth::mfa::CLIENT_CREDENTIALS_AMR`]; this crate does not
    /// interpret them.
    ///
    /// # Wire compatibility
    ///
    /// [`serde(default)`] makes a token minted before this field existed
    /// deserialize to an empty vector, and
    /// [`serde(skip_serializing_if = "Vec::is_empty")`] keeps an empty
    /// `amr` off the wire entirely — so a token with no authentication
    /// methods (a hand-signed, operator-synthesised or refreshed claim set)
    /// is byte-for-byte what it was before this field was added, and only a
    /// token that really carries proofs grows the `amr` key. An empty
    /// vector therefore means "no proof recorded", never "proved nothing":
    /// consumers must treat it as a missing claim, not as an assertion.
    ///
    /// [`RFC 8176`]: https://www.rfc-editor.org/rfc/rfc8176
    /// [`serde(default)`]: https://serde.rs/field-attrs
    /// [`serde(skip_serializing_if = "Vec::is_empty")`]: https://serde.rs/field-attrs
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// Which client this session was minted for — a **public client
    /// identifier** such as `arona` or `harness:<id>`.
    ///
    /// `None` means a first-party interactive login with no client
    /// attribution: a browser sign-in or an account switch, where the session
    /// belongs to the person at the keyboard rather than to a client acting on
    /// their behalf. Consumers must treat it as a missing claim, not as an
    /// assertion that no client was involved.
    ///
    /// # The value domain is the consumer's
    ///
    /// This crate carries the string verbatim and never judges it: an empty
    /// string and a value containing `:` (the `harness:<id>` form carries one)
    /// both round-trip here, because whether either is legal depends on the
    /// layer that owns the identifier registry — an OAuth `client_id` on one
    /// hop, a signed segment in a format that uses `:` as its separator on
    /// another. A second opinion in this crate could only disagree with that
    /// layer, so validation belongs to the consumer. A claim is attribution,
    /// never an authorization: consumers validate before they act on it.
    ///
    /// # Wire compatibility
    ///
    /// [`serde(default)`] makes a token minted before this field existed
    /// deserialize to `None`, and
    /// [`serde(skip_serializing_if = "Option::is_none")`] keeps an absent
    /// client off the wire entirely — so a first-party session serialises
    /// byte-for-byte as it did before this field was added, and only a session
    /// that really came from a client grows the `client_id` key.
    ///
    /// [`serde(default)`]: https://serde.rs/field-attrs
    /// [`serde(skip_serializing_if = "Option::is_none")`]: https://serde.rs/field-attrs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// The most `amr` entries a session token carries. A factor journey names at
/// most a few; the bound exists so a forged or hand-built claim cannot make
/// the signing side serialise an unbounded list (a verifier accepts whatever
/// arrives).
pub const AMR_MAX_ENTRIES: usize = 8;

impl TokenClaims {
    pub fn new(
        user_id: Uuid,
        username: String,
        token_type: TokenType,
        ttl_secs: u64,
        issuer: &str,
    ) -> Self {
        let now = Utc::now();
        let iat = now.timestamp() as usize;
        let exp = (now.timestamp() as u64 + ttl_secs) as usize;
        Self {
            sub: user_id.to_string(),
            username,
            token_type,
            iat,
            exp,
            iss: issuer.into(),
            jti: Uuid::new_v4().to_string(),
            sid: None,
            roles: Vec::new(),
            user_id: None,
            tenant_id: None,
            relay_id: None,
            workspace_id: None,
            permissions: Vec::new(),
            aud: None,
            amr: Vec::new(),
            client_id: None,
        }
    }

    pub fn with_session(mut self, sid: impl Into<String>) -> Self {
        self.sid = Some(sid.into());
        self
    }

    pub fn with_roles(mut self, roles: Vec<String>) -> Self {
        self.roles = roles;
        self
    }

    pub fn with_user_id(mut self, user_id: impl Into<String>) -> Self {
        self.user_id = Some(user_id.into());
        self
    }

    pub fn with_tenant(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = Some(tenant_id.into());
        self
    }

    pub fn with_relay(mut self, relay_id: impl Into<String>) -> Self {
        self.relay_id = Some(relay_id.into());
        self
    }

    /// Scope the session to one workspace (RBAC partitioning). The token
    /// carries the workspace uuid; consumers pass it to
    /// `resolve_permissions_in(..., Some(workspace_id))` so workspace-
    /// scoped grants apply during this session.
    pub fn with_workspace(mut self, workspace_id: impl Into<String>) -> Self {
        self.workspace_id = Some(workspace_id.into());
        self
    }

    pub fn with_permissions(mut self, permissions: Vec<String>) -> Self {
        self.permissions = permissions;
        self
    }

    pub fn with_audience(mut self, aud: impl Into<String>) -> Self {
        self.aud = Some(aud.into());
        self
    }

    /// Record the authentication methods this session was proved with, as
    /// the [`RFC 8176`] `amr` claim.
    ///
    /// The values are the pipeline's own names (`pwd`, `otp`, `fido`,
    /// `client_credentials`, …) — see the field docs on [`Self::amr`] for
    /// the wire-compat rules. The builder does not validate
    /// them: the login pipeline is where the proof is decided, and a second
    /// opinion here would only be able to disagree with it.
    ///
    /// The one thing it does bound is size: a signed token is a wire object
    /// every gateway deserialises on every request, so a list longer than
    /// [`AMR_MAX_ENTRIES`] is truncated to that many entries rather than
    /// carried whole. A password-plus-factor login names at most a handful,
    /// so in practice only an oversized or hand-built claim meets it. A
    /// verifier still accepts whatever arrives; the bound is the issuer's side.
    ///
    /// [`RFC 8176`]: https://www.rfc-editor.org/rfc/rfc8176
    pub fn with_amr(mut self, amr: Vec<String>) -> Self {
        self.amr = if amr.len() > AMR_MAX_ENTRIES {
            amr.into_iter().take(AMR_MAX_ENTRIES).collect()
        } else {
            amr
        };
        self
    }

    /// Record which client this session was minted for, as the `client_id`
    /// claim.
    ///
    /// The value is carried verbatim — see the field docs on
    /// [`Self::client_id`] for why this crate does not validate it, and what
    /// an absent client means.
    pub fn with_client(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// The authentication methods recorded on this token.
    ///
    /// An empty slice means the token carries no `amr` claim (it was minted
    /// before the claim existed, or by an issuer that did not record a
    /// proof) — **not** that the subject proved nothing. A host deciding a
    /// clearance must treat the two as needing re-authentication, never as
    /// a pass.
    #[must_use]
    pub fn amr(&self) -> &[String] {
        &self.amr
    }

    /// The token subject's stable user identifier — the `sub` claim, which
    /// this crate binds to the user UUID.
    ///
    /// Migration-safe counterpart of
    /// `kirino::auth::credential::basic::Claims::sub_uuid`: in that claim
    /// set the UUID lives in `user_id`, while here it is `sub` — this
    /// accessor returns it uniformly.
    #[must_use]
    pub fn sub_uuid(&self) -> &str {
        &self.sub
    }

    /// The token subject's username — the `username` claim.
    ///
    /// Migration-safe counterpart of
    /// `kirino::auth::credential::basic::Claims::sub_username`: in that
    /// claim set the username is what `sub` carries.
    #[must_use]
    pub fn sub_username(&self) -> &str {
        &self.username
    }

    pub fn expiration(&self) -> DateTime<Utc> {
        DateTime::from_timestamp(self.exp as i64, 0).unwrap_or(DateTime::UNIX_EPOCH)
    }

    pub fn is_expired(&self) -> bool {
        Utc::now().timestamp() as usize >= self.exp
    }
}

/// A pair of access + refresh tokens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_accessors_pin_cross_crate_semantics() {
        let uid = Uuid::new_v4();
        let claims = TokenClaims::new(uid, "alice".into(), TokenType::Access, 60, "kirino");
        // Semantic accessors agree with the root crate's Claims accessors
        // regardless of which claim set carries which value.
        assert_eq!(claims.sub_uuid(), uid.to_string());
        assert_eq!(claims.sub_username(), "alice");
        // Wire compatibility: this claim set still carries the user UUID in
        // `sub` and the login name in `username` — do not silently change
        // either.
        let json = serde_json::to_string(&claims).unwrap();
        assert!(json.contains(&format!("\"sub\":\"{uid}\"")), "{json}");
        assert!(json.contains("\"username\":\"alice\""), "{json}");
    }

    fn base() -> TokenClaims {
        TokenClaims::new(
            Uuid::new_v4(),
            "alice".into(),
            TokenType::Access,
            60,
            "kirino",
        )
    }

    /// MUT:amr-serialized — a session that recorded proofs carries them on
    /// the wire, as an array of the pipeline's own names in presentation
    /// order. `["pwd","otp"]` is the exact shape a password-plus-TOTP grant
    /// produces, and a host reads it to derive the capability tier.
    #[test]
    fn a_non_empty_amr_is_serialized() {
        let claims = base().with_amr(vec!["pwd".into(), "otp".into()]);
        let json = serde_json::to_string(&claims).unwrap();
        assert!(
            json.contains(r#""amr":["pwd","otp"]"#),
            "a proved session must carry its proof: {json}"
        );

        // The accessor is the claim, not a copy of it.
        assert_eq!(claims.amr(), ["pwd", "otp"]);
    }

    /// MUT:amr-empty-skipped — an empty `amr` must NOT appear on the wire.
    ///
    /// This is what keeps the change additive at the byte level: refresh
    /// pairs and operator-synthesised claims (which record no proof) are
    /// serialized exactly as they were before the field existed, so no
    /// deployed verifier sees an unfamiliar `"amr":[]` key, and tokens that
    /// never had the claim do not grow one.
    #[test]
    fn an_empty_amr_is_omitted_from_the_wire() {
        let mut claims = base();
        assert!(claims.amr().is_empty(), "new() starts with no proof");
        let json = serde_json::to_string(&claims).unwrap();
        assert!(
            !json.contains("amr"),
            "an empty amr must not reach the wire: {json}"
        );

        // Nor does the builder manufacturing an empty vector add the key.
        claims = claims.with_amr(Vec::new());
        let json = serde_json::to_string(&claims).unwrap();
        assert!(!json.contains("amr"), "{json}");
    }

    /// MUT:amr-backward-compatible — a token minted before this field existed
    /// (no `amr` key at all) still deserializes, and lands on an empty
    /// vector. Without `#[serde(default)]` this is a hard error, which would
    /// invalidate every session in flight on upgrade.
    #[test]
    fn a_legacy_token_without_amr_deserializes_to_empty() {
        let legacy = r#"{
            "sub": "00000000-0000-0000-0000-000000000000",
            "username": "alice",
            "token_type": "access",
            "iat": 1,
            "exp": 2,
            "iss": "kirino",
            "jti": "legacy-1"
        }"#;
        let claims: TokenClaims = serde_json::from_str(legacy).expect("a legacy token must parse");
        assert!(
            claims.amr().is_empty(),
            "absence is not evidence of a proof"
        );
    }

    /// A list past the bound is truncated, not carried whole: the token is
    /// deserialised on every request, so its size is a property of every
    /// gateway that trusts it.
    ///
    /// MUT:amr-unbounded (dropping the truncation reds this).
    #[test]
    fn an_oversized_amr_is_truncated_to_the_bound() {
        let claims = TokenClaims::new(Uuid::nil(), "u".into(), TokenType::Access, 60, "iss")
            .with_amr((0..AMR_MAX_ENTRIES + 40).map(|i| i.to_string()).collect());
        // The number itself is pinned, not the constant: a pin that compared
        // against `AMR_MAX_ENTRIES` would move with it and never notice.
        assert_eq!(claims.amr().len(), 8);
        assert_eq!(AMR_MAX_ENTRIES, 8);
        assert_eq!(claims.amr()[0], "0", "the truncation keeps the head");
    }

    /// MUT:amr-round-trip — the claim survives a serialize/deserialize cycle
    /// intact, in order.
    #[test]
    fn amr_round_trips() {
        let claims = base().with_amr(vec!["pwd".into(), "fido".into()]);
        let json = serde_json::to_string(&claims).unwrap();
        let back: TokenClaims = serde_json::from_str(&json).unwrap();
        assert_eq!(back.amr(), ["pwd", "fido"]);
    }

    /// MUT:amr-clients-credentials — a machine credential is a recorded,
    /// stated proof, not an absent one: it serializes like any other amr and
    /// stays distinct from the empty vector a legacy token lands on.
    #[test]
    fn a_machine_credential_is_a_stated_proof_not_an_absent_one() {
        let machine = base().with_amr(vec!["client_credentials".into()]);
        let legacy: TokenClaims = serde_json::from_str(
            r#"{"sub":"s","username":"u","token_type":"access","iat":1,"exp":2,"iss":"i","jti":"j"}"#,
        )
        .unwrap();
        let json = serde_json::to_string(&machine).unwrap();
        assert!(json.contains(r#""amr":["client_credentials"]"#), "{json}");
        assert_ne!(machine.amr(), legacy.amr());
    }

    /// MUT:client-absent-claim — a token minted before this claim existed
    /// (no `client_id` key at all) still deserializes, and lands on
    /// `None`. Absence is not an assertion that no client was involved; it
    /// is a first-party session that carries no attribution.
    #[test]
    fn a_legacy_token_without_client_id_deserializes_to_none() {
        let legacy = r#"{
            "sub": "00000000-0000-0000-0000-000000000000",
            "username": "alice",
            "token_type": "access",
            "iat": 1,
            "exp": 2,
            "iss": "kirino",
            "jti": "legacy-1"
        }"#;
        let claims: TokenClaims = serde_json::from_str(legacy).expect("a legacy token must parse");
        assert_eq!(
            claims.client_id, None,
            "absence is a first-party session, not a client"
        );
    }

    /// MUT:client-none-bytes — an unattributed session serialises to exactly
    /// the bytes it did before the claim existed.
    ///
    /// `PRE_CHANGE` is a **literal copy of the pre-change serialisation**,
    /// not a value computed here: every optional claim is absent, so the
    /// pre-change writer emitted the seven always-present fields in
    /// declaration order and stopped there. Deserialising that string and
    /// serialising it back must therefore be an identity — any key the new
    /// field adds (`"client_id":null`) is a wire change, and a key it
    /// reorders is one too.
    ///
    /// The test deliberately names no `client_id` API: it is the same
    /// assertion the pre-change tree can run, which is what makes it a
    /// statement about *those* bytes rather than about this test's own
    /// round-trip.
    #[test]
    fn an_unattributed_session_serializes_to_the_pre_change_bytes() {
        const PRE_CHANGE: &str = r#"{"sub":"4e2f1c9a-8b7d-4f3e-9a2b-1c5d6e7f8a9b","username":"alice","token_type":"access","iat":1700000000,"exp":1700003600,"iss":"kirino","jti":"legacy-1"}"#;
        let claims: TokenClaims =
            serde_json::from_str(PRE_CHANGE).expect("the pre-change bytes must parse");
        let json = serde_json::to_string(&claims).expect("serialize");
        assert_eq!(
            json, PRE_CHANGE,
            "an absent client must not change a single byte"
        );
    }

    /// MUT:client-none-omitted — a session minted with no client carries no
    /// `client_id` key at all.
    ///
    /// `new()` is where every issuer starts, so its default is the claim's
    /// default: a hand-built or refreshed claim set must not grow an
    /// unattributed key by accident.
    #[test]
    fn a_new_session_carries_no_client_key() {
        let claims = base();
        assert_eq!(claims.client_id, None, "new() starts unattributed");
        let json = serde_json::to_string(&claims).unwrap();
        assert!(
            !json.contains("client_id"),
            "an unattributed session must not grow the key: {json}"
        );
    }

    /// MUT:client-value-unjudged — the crate carries whatever string it is
    /// given, and `Some("")` stays distinguishable from `None`.
    ///
    /// Whether an empty value or one containing `:` is legal belongs to the
    /// layer that owns the identifier registry, so this crate must not
    /// collapse `Some("")` into "no client" on the way out: that judgement
    /// would be invisible to the consumer and unarguable by it.
    #[test]
    fn an_empty_or_colon_bearing_client_is_carried_without_judgement() {
        for value in ["", "x:y"] {
            let claims = base().with_client(value);
            assert_eq!(claims.client_id.as_deref(), Some(value));
            let json = serde_json::to_string(&claims).unwrap();
            assert!(
                json.contains(r#""client_id":""#),
                "a stated client must reach the wire even when it looks empty: {json}"
            );
            let back: TokenClaims = serde_json::from_str(&json).unwrap();
            assert_eq!(back.client_id.as_deref(), Some(value), "{json}");
        }
    }

    /// MUT:client-round-trip — a client that a real issuer names survives a
    /// serialize/deserialize cycle intact, including the family's
    /// `harness:<id>` form whose `:` is a separator elsewhere.
    #[test]
    fn a_client_id_round_trips() {
        let claims = base().with_client("harness:01J9Z6Q0X2");
        let json = serde_json::to_string(&claims).unwrap();
        let back: TokenClaims = serde_json::from_str(&json).unwrap();
        assert_eq!(back.client_id.as_deref(), Some("harness:01J9Z6Q0X2"));

        // A plain public identifier is the ordinary case, not the exotic one.
        let claims = base().with_client("arona");
        let back: TokenClaims =
            serde_json::from_str(&serde_json::to_string(&claims).unwrap()).unwrap();
        assert_eq!(back.client_id.as_deref(), Some("arona"));
    }
}
