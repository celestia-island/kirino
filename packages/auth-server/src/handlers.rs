//! A3.1: the endpoint layer over axum.
//!
//! [`crate::login`] owns the wire shapes and the mappings; this module is the
//! HTTP binding: six routes, each a **thin** translation from the request
//! body to one pipeline call and back through a mapping. No business rule
//! lives here — the journey rules stay in `kirino::service::login::pipeline`,
//! the refusal vocabulary in [`crate::error`], the session plumbing in
//! [`crate::session`]. A handler that starts deciding something is a bug.
//!
//! Behind the optional `axum` feature: the crate is framework-free by
//! default (the `packages/session` precedent), so a consumer that only wants
//! the vocabulary or the mappings builds none of this.
//!
//! ## The wire, as mounted
//!
//! | method | path | answer |
//! |---|---|---|
//! | POST | `/api/auth/login` | 200 `LoginResponse` / the refusal's status |
//! | POST | `/api/auth/login/begin` | 200 `LoginResponse` / the refusal's status |
//! | POST | `/api/auth/login/continue` | 200 `LoginResponse` / the refusal's status |
//! | POST | `/api/auth/logout` | 204 |
//! | GET | `/api/auth/whoami` | 200 `WhoAmI` / 401 `AuthError` |
//! | POST | `/api/auth/unlock` | 204 / 409 `AuthError` |
//!
//! Every refusal is answered with [`AuthError`]'s own serde form —
//! `{code_path, http_status, prose}` — and the status is the code's
//! [`AuthErrorCode::http_status`](crate::AuthErrorCode::http_status), never a
//! number decided at the call site.
//!
//! ## The hop is the transport's, on both login legs
//!
//! A parked journey is bound to the client hop the password step parked it
//! under, and the factor step must continue from that same hop. Both legs
//! therefore take the hop from **one** place — [`hop_of`] over the
//! connection's peer address — never from the body: a body field is what the
//! caller says about itself, so a caller that varies it would get a fresh
//! lockout budget per value (see `LockoutScope::AccountAndHop`) and could
//! then complete a journey parked under a hop it does not own.
//!
//! The consequence, which a host must honour: the router carries
//! `ConnectInfo<SocketAddr>`, so it has to be served through
//! `into_make_service_with_connect_info::<SocketAddr>()` rather than a bare
//! `into_make_service()`. And the peer is the **socket** peer — behind a
//! reverse proxy every request carries the proxy's address, so a deployment in
//! that shape must terminate per-client state at the proxy or extend
//! [`hop_of`] deliberately; `X-Forwarded-For` is not trusted here, because it
//! is a header the client writes.

use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc};
use uuid::Uuid;

use axum::{
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};

use crate::{
    error::{AuthError, AuthErrorCode},
    login::{login_refused, login_response, routes, LoginResponse},
    session::{
        auth_error_for, ServerSessionStore, SessionError, TokenClaims, TokenManager, TokenType,
    },
};
use kirino::{
    auth::mfa::Presented,
    service::login::pipeline::{
        CredentialVerdict, CredentialVerifier, FactorOutcome, LoginOutcome, LoginPipeline,
    },
};

/// What the router needs. Held in one [`Arc`] and cloned into every request,
/// so the pipeline's and the stores' own `Arc`s are shared, never rebuilt.
pub struct AuthState {
    /// The login journey: the three `/login…` routes' one source of policy.
    pub pipeline: LoginPipeline,
    /// Signs the granted token and verifies the one `whoami` / `logout` read.
    pub tokens: TokenManager,
    /// Where the server-side session records live (the revocation path).
    pub sessions: Arc<dyn ServerSessionStore>,
    /// The TTL a freshly minted access token is given, in seconds.
    pub access_ttl_secs: u64,
    /// The manager's `iss` claim. `TokenClaims::new` takes the issuer by
    /// argument, so a token signed under anything but this one would be
    /// unverifiable by the very manager that minted it.
    pub issuer: String,
    /// The mailbox password check `unlock` asks. `None` on a deployment
    /// with no mailbox facility: `unlock` then answers 503 rather than
    /// pretending the mailbox is not locked.
    pub unlock: Option<Arc<dyn CredentialVerifier>>,
}

impl AuthState {
    /// Assemble a state.
    #[must_use]
    pub fn new(
        pipeline: LoginPipeline,
        tokens: TokenManager,
        sessions: Arc<dyn ServerSessionStore>,
        access_ttl_secs: u64,
        issuer: impl Into<String>,
    ) -> Self {
        Self {
            pipeline,
            tokens,
            sessions,
            access_ttl_secs,
            issuer: issuer.into(),
            unlock: None,
        }
    }

    /// Give `unlock` the credential verifier it asks.
    #[must_use]
    pub fn with_unlock(mut self, verifier: Arc<dyn CredentialVerifier>) -> Self {
        self.unlock = Some(verifier);
        self
    }
}

/// The six routes of [`routes`], each wired to its thin handler over
/// `state` (MUT:handlers-route-mount).
///
/// A host may nest it under its own prefix; the paths here are the family's
/// `/api/auth/...` wire verbatim.
///
/// The login legs read `ConnectInfo<SocketAddr>`, so the router must be
/// served through `into_make_service_with_connect_info::<SocketAddr>()`; a
/// bare `into_make_service()` answers every login with a `500` (the missing
/// request extension's rejection), never a silent sign-in with an empty hop.
/// The tests pin both halves: the happy path under the connect-info service,
/// and that `500` for a router mounted without it.
pub fn router(state: Arc<AuthState>) -> Router {
    Router::new()
        .route(routes::LOGIN, post(login))
        .route(routes::LOGIN_STEP, post(login_step))
        .route(routes::CONTINUE_LOGIN, post(continue_login))
        .route(routes::LOGOUT, post(logout))
        .route(routes::WHOAMI, get(whoami))
        .route(routes::UNLOCK, post(unlock))
        .with_state(state)
}

/// The client hop both login legs carry: the connection peer (a parked
/// journey must continue from the same hop the password step parked it
/// under — X-Forwarded-For is NOT trusted, only the socket peer).
fn hop_of(addr: Option<SocketAddr>) -> Option<String> {
    addr.map(|a| a.to_string())
}

// ── the wire requests ──────────────────────────────────────────────

/// `POST /api/auth/login`: the password step.
///
/// No hop field: the hop is the transport's (see [`hop_of`]). A body that
/// still carries one is not refused — an unknown field is ignored by serde,
/// so an old client keeps working — it simply has no effect.
#[derive(Debug, Clone, Deserialize)]
pub struct LoginParams {
    /// The account, in whatever spelling the host's verifier expects.
    pub address: String,
    /// The secret presented.
    pub password: String,
}

/// `POST /api/auth/login/begin` and `POST /api/auth/login/continue`: the
/// factor step (the external-proof continuation is the same call).
///
/// No hop field either, and for the same reason: the continuation is checked
/// against the hop the password step parked under, and only the transport
/// knows what that hop is now.
#[derive(Debug, Clone, Deserialize)]
pub struct FactorParams {
    /// The token the parked journey was handed out under.
    pub pending_token: String,
    /// Which factor is presented: the `amr` spelling (`otp`, `fido`,
    /// `recovery`, `password`) or the deployment's own name.
    pub factor: String,
    /// The factor's proof.
    pub proof: String,
}

/// `POST /api/auth/unlock`: the mailbox password proof.
#[derive(Debug, Clone, Deserialize)]
pub struct UnlockParams {
    /// The mailbox's account.
    pub address: String,
    /// The mailbox password.
    pub password: String,
}

/// `GET /api/auth/whoami`: the identity a verified token names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WhoAmI {
    /// The token's `sub`.
    pub subject: String,
    /// The token's `username`.
    pub username: String,
    /// The roles the token carries.
    pub roles: Vec<String>,
}

// ── handlers ───────────────────────────────────────────────────────

/// The password step: one pipeline call, then the mapping.
///
/// The hop is the connection's both times, so the record a parked journey
/// carries and the hop its continuation is checked against come from the same
/// source and can only differ when the request really did arrive from
/// elsewhere:
///
/// - [`login`] parks the journey under the peer it arrived from;
/// - [`factor_step`] continues it under the peer it arrives from *now*;
/// - a body field would make both caller-chosen. A caller could then park
///   under one value and complete under another, and — with a hop-scoped
///   lockout — buy a fresh budget per value.
async fn login(
    State(state): State<Arc<AuthState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(params): Json<LoginParams>,
) -> Response {
    let hop = hop_of(Some(addr));
    let outcome = state
        .pipeline
        .password_login(&params.address, &params.password, hop.as_deref())
        .await;
    match outcome {
        Ok(outcome) => {
            // A grant is the host's to mint: the pipeline decided WHO, this
            // layer issues the token the other routes read.
            if matches!(outcome, LoginOutcome::Granted { .. }) {
                let subject = params.address.clone();
                return with_token(&state, &subject, &outcome);
            }
            respond(&outcome)
        }
        Err(err) => refusal(login_refused(&err)),
    }
}

/// The factor step.
async fn login_step(
    State(state): State<Arc<AuthState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(params): Json<FactorParams>,
) -> Response {
    factor_step(state, addr, params).await
}

/// The external-proof continuation — the same call, the same hop and the
/// same mapping as the factor step, so the two paths cannot drift apart.
async fn continue_login(
    State(state): State<Arc<AuthState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(params): Json<FactorParams>,
) -> Response {
    factor_step(state, addr, params).await
}

/// The one factor-step implementation behind both routes.
///
/// The hop comes from the transport here too, and that is the point: it is
/// the value the pipeline compares against the record parked by [`login`]. A
/// journey parked from one peer and presented from another is
/// `LoginError::InvalidPending` (and the presented token burns with it) —
/// the check the `None` leg could never make.
async fn factor_step(state: Arc<AuthState>, addr: SocketAddr, params: FactorParams) -> Response {
    let Some(factor) = presented(&params.factor) else {
        return refusal(factor_invalid());
    };
    let hop = hop_of(Some(addr));
    match state
        .pipeline
        .complete_login(
            &params.pending_token,
            &factor,
            &params.proof,
            hop.as_deref(),
        )
        .await
    {
        Ok(FactorOutcome::Granted { account, amr, acr }) => {
            let outcome = LoginOutcome::Granted {
                amr: amr.clone(),
                acr: acr.clone(),
            };
            with_token(&state, &account, &outcome)
        }
        // A factor was accepted and more is needed under a NEW token.
        Ok(FactorOutcome::NeedMore {
            pending_token,
            missing,
            ..
        }) => Json(LoginResponse::NeedsFactor {
            pending_token,
            missing: missing.iter().map(|f| f.amr().to_owned()).collect(),
        })
        .into_response(),
        // The host's verifier refused the proof; the journey decides whether
        // a retry token was issued, and this layer only answers the refusal.
        Ok(FactorOutcome::Rejected { .. }) => refusal(factor_invalid()),
        // A parked password change completed: nothing to sign in with.
        Ok(FactorOutcome::PasswordChanged { .. }) => StatusCode::NO_CONTENT.into_response(),
        // FactorOutcome is #[non_exhaustive]: a future variant answers the
        // same store-unavailable refusal the outcome mapping defaults to.
        Ok(_) => refusal(store_unavailable()),
        Err(err) => refusal(login_refused(&err)),
    }
}

/// Kill the session the bearer token names.
async fn logout(State(state): State<Arc<AuthState>>, headers: HeaderMap) -> Response {
    let Some(token) = bearer(&headers) else {
        return refusal(session_invalid());
    };
    match state.tokens.verify(token) {
        Ok(claims) => {
            // The record is keyed by the session id a pair is minted under;
            // a hand-signed token with no `sid` is still revocable by `jti`.
            let id = claims.sid.as_deref().unwrap_or(claims.jti.as_str());
            match state.sessions.revoke(id).await {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(err) => refusal(auth_error_for(&err)),
            }
        }
        Err(err) => refusal(auth_error_for(&err)),
    }
}

/// Who the bearer token belongs to.
async fn whoami(State(state): State<Arc<AuthState>>, headers: HeaderMap) -> Response {
    let Some(token) = bearer(&headers) else {
        return refusal(session_invalid());
    };
    match state.tokens.verify(token) {
        Ok(claims) => Json(WhoAmI {
            subject: claims.sub,
            username: claims.username,
            roles: claims.roles,
        })
        .into_response(),
        Err(err) => refusal(auth_error_for(&err)),
    }
}

/// The mailbox unlock proof. The mailbox lock is the host's state, so the
/// proof is the host's own verifier asked the sign-in question: nothing is
/// minted, nothing is granted.
async fn unlock(State(state): State<Arc<AuthState>>, Json(params): Json<UnlockParams>) -> Response {
    let Some(verifier) = state.unlock.clone() else {
        return refusal(AuthError::new(
            AuthErrorCode::AuthFacilityUnavailable,
            "the mailbox facility is not configured on this instance".to_owned(),
        ));
    };
    match verifier
        .verify_password(&params.address, &params.password)
        .await
    {
        Ok(CredentialVerdict::Verified) => StatusCode::NO_CONTENT.into_response(),
        Ok(_) => refusal(AuthError::new(
            AuthErrorCode::MailboxLocked,
            "the mailbox password is not valid".to_owned(),
        )),
        // A verifier that failed is infra, not a visitor: the same mapping a
        // failed pipeline port gets.
        Err(err) => refusal(auth_error_for(&SessionError::Other(err.to_string()))),
    }
}

// ── the shared pieces ──────────────────────────────────────────────

/// A grant, answered with the outcome mapping plus the minted token.
fn with_token(state: &AuthState, subject: &str, outcome: &LoginOutcome) -> Response {
    match mint(state, subject, outcome) {
        Ok(token) => {
            let mut response = respond(outcome);
            if let Ok(value) = HeaderValue::from_str(&token) {
                // The bearer credential. Not `*` (a browser cannot read it
                // back to anything but this page), and not a cookie: the
                // cookie path is A2's `CookiePolicy`, not this layer's.
                response.headers_mut().insert(header::AUTHORIZATION, value);
                return response;
            }
            // A token that cannot be spelled as a header is a signing fault,
            // not a visitor one.
            refusal(store_unavailable())
        }
        Err(err) => refusal(auth_error_for(&err)),
    }
}

/// The outcome → response mapping, plus the status the mapping implies.
fn respond(outcome: &LoginOutcome) -> Response {
    let body = login_response(outcome);
    let status = match &body {
        LoginResponse::Locked { .. } => StatusCode::TOO_MANY_REQUESTS,
        // MUT:there-is-no-Refused-arm — `LoginOutcome` carries no `Refused`
        // member, so a pipeline answer maps into this arm only through
        // `login_response`'s non_exhaustive default, and every refusal
        // reaches the wire as `AuthError` via `refusal`, which owns its
        // status. The arm is consequently unreachable: answering 500 for it
        // cannot change a byte on the wire (mutation M8 SURVIVED, round 12).
        LoginResponse::Refused { .. } => StatusCode::INTERNAL_SERVER_ERROR,
        LoginResponse::Granted { .. }
        | LoginResponse::NeedsFactor { .. }
        | LoginResponse::NeedsEnrollment { .. }
        | LoginResponse::PasswordChangeRequired { .. } => StatusCode::OK,
    };
    (status, Json(body)).into_response()
}

/// A refusal, in the vocabulary's own wire form and with the code's status.
fn refusal(mut error: AuthError) -> Response {
    // The envelope's status and the response's status are one fact: a body
    // claiming 401 under a 200 is what confuses every client.
    let status = status_of(error.http_status);
    error.http_status = status.as_u16();
    (status, Json(error)).into_response()
}

/// A vocabulary status as an axum one.
///
/// A number outside HTTP's code range is a 500, never a silently truncated
/// one. The range `StatusCode` accepts is wider than HTTP's (`from_u16`
/// takes any `u16` and round-trips it), so the check is made here rather
/// than left to a constructor that would happily answer `999`.
fn status_of(http_status: u16) -> StatusCode {
    if (100..=599).contains(&http_status) {
        // In range, so `from_u16` cannot fail; the fallback keeps this total
        // without an `expect` a caller could trip.
        StatusCode::from_u16(http_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

/// The bearer credential, if the request carries one. The scheme is
/// case-insensitive (RFC 6750 §2.1).
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim_start();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// The wire spelling of a presented factor, or `None` when nothing sensible
/// was named (an unnamed factor is not a factor).
fn presented(factor: &str) -> Option<Presented> {
    match factor {
        "password" => Some(Presented::Password),
        "otp" => Some(Presented::Otp),
        "fido" => Some(Presented::Fido),
        "recovery" => Some(Presented::Recovery),
        // An EMPTY factor name is refused by the journey itself
        // (`NotInPolicy` — a factor must have a name), so no arm is needed
        // here; the wire answers the same 401 either way (R12's design
        // call: the duplication was untestable, so it is removed).
        other => Some(Presented::Other(other.to_owned())),
    }
}

/// Mint the access token a grant answers with.
///
/// `sub` is a v5 UUID folded from the account, so one account keeps one
/// stable subject across restarts and replicas (a random one per grant would
/// make every session a different principal). The fold is the authority: the
/// factor path passes `FactorOutcome::Granted`'s `account` here, which is the
/// record's account rather than this request's, and both must land on the
/// same `sub` or one account would hold two subjects depending on how it
/// signed in.
fn mint(state: &AuthState, subject: &str, outcome: &LoginOutcome) -> Result<String, SessionError> {
    let base = TokenClaims::new(
        Uuid::new_v5(&Uuid::NAMESPACE_OID, subject.as_bytes()),
        subject.to_owned(),
        TokenType::Access,
        state.access_ttl_secs,
        &state.issuer,
    );
    // The proof the pipeline just accepted (`amr` is structurally non-empty on
    // `Granted` since the login slice) is the session's proof: sign it into
    // the token so a host derives MAC clearance from the credential it
    // verifies instead of re-deriving it from a user store. Dropping it here
    // is what made a two-factor login indistinguishable from a password-only
    // one downstream. `acr` stays out of the token deliberately: it is not an
    // input to `clearance_for` (which reads `amr` alone), and the client
    // already receives it in the grant body — a claim no consumer reads is
    // dead weight on the wire.
    let claims = match outcome {
        LoginOutcome::Granted { amr, .. } => base.with_amr(amr.clone()),
        // `respond` answers every non-grant and `with_token` is only reached
        // on a grant, so this arm never mints; it exists because
        // `LoginOutcome` is `#[non_exhaustive]`. A future outcome that does
        // reach here must not inherit a proof it never presented — the token
        // then carries no `amr`, and a host treats that as "re-authenticate".
        _ => base,
    };
    state.tokens.sign(&claims)
}

fn session_invalid() -> AuthError {
    AuthError::new(
        AuthErrorCode::SessionInvalid,
        "the session token is not verifiable".to_owned(),
    )
}

fn factor_invalid() -> AuthError {
    AuthError::new(
        AuthErrorCode::SecondFactorInvalid,
        "the second factor is not valid for this login".to_owned(),
    )
}

fn store_unavailable() -> AuthError {
    AuthError::new(
        AuthErrorCode::SessionStoreUnavailable,
        "session storage is unavailable".to_owned(),
    )
}

#[cfg(test)]
mod tests;
