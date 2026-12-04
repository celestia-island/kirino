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

use std::sync::Arc;

use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use kirino::{
    auth::mfa::Presented,
    service::login::pipeline::{
        CredentialVerdict, CredentialVerifier, FactorOutcome, LoginOutcome, LoginPipeline,
    },
};

use crate::{
    error::{AuthError, AuthErrorCode},
    login::{login_refused, login_response, routes, LoginResponse},
    session::{
        auth_error_for, ServerSessionStore, SessionError, TokenClaims, TokenManager, TokenType,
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

// ── the wire requests ──────────────────────────────────────────────

/// `POST /api/auth/login`: the password step.
#[derive(Debug, Clone, Deserialize)]
pub struct LoginParams {
    /// The account, in whatever spelling the host's verifier expects.
    pub address: String,
    /// The secret presented.
    pub password: String,
    /// The client hop the parked journey is bound to. A deployment that
    /// counts per hop must fill this from the transport layer it trusts;
    /// the body value is only what an unmediated caller says about itself.
    #[serde(default)]
    pub hop: Option<String>,
}

/// `POST /api/auth/login/begin` and `POST /api/auth/login/continue`: the
/// factor step (the external-proof continuation is the same call).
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
async fn login(State(state): State<Arc<AuthState>>, Json(params): Json<LoginParams>) -> Response {
    let outcome = state
        .pipeline
        .password_login(&params.address, &params.password, params.hop.as_deref())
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
    Json(params): Json<FactorParams>,
) -> Response {
    factor_step(state, params).await
}

/// The external-proof continuation — the same call and the same mapping as
/// the factor step, so the two paths cannot drift apart.
async fn continue_login(
    State(state): State<Arc<AuthState>>,
    Json(params): Json<FactorParams>,
) -> Response {
    factor_step(state, params).await
}

/// The one factor-step implementation behind both routes.
async fn factor_step(state: Arc<AuthState>, params: FactorParams) -> Response {
    let Some(factor) = presented(&params.factor) else {
        return refusal(factor_invalid());
    };
    match state
        .pipeline
        .complete_login(&params.pending_token, &factor, &params.proof, None)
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
    match mint(state, subject) {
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
        LoginResponse::Refused { error } => status_of(error.http_status),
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
        "" => None,
        other => Some(Presented::Other(other.to_owned())),
    }
}

/// Mint the access token a grant answers with.
///
/// `sub` is a v5 UUID folded from the account as the host spelled it, so one
/// account keeps one stable subject across restarts and replicas (a random
/// one per grant would make every session a different principal).
fn mint(state: &AuthState, subject: &str) -> Result<String, SessionError> {
    let claims = TokenClaims::new(
        Uuid::new_v5(&Uuid::NAMESPACE_OID, subject.as_bytes()),
        subject.to_owned(),
        TokenType::Access,
        state.access_ttl_secs,
        &state.issuer,
    );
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
