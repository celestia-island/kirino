//! A3.1's handler tests: every assertion drives a real [`axum::Router`]
//! through tower's `oneshot`, so routing, extraction and mapping are proven
//! together rather than one at a time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use tower::ServiceExt;

use kirino::{
    auth::{
        mfa::{Factor, Presented},
        passport::static_password::{hash_password, verify_password},
        store::memory::MemoryConsumableStore,
    },
    rbac::policy::PasswordState,
    service::login::pipeline::{
        CredentialVerdict, CredentialVerifier, FactorSource, JourneyRecord, LoginPipeline,
        MfaRequirement,
    },
};

use super::*;
use crate::session::{InMemoryServerSessionStore, ServerSession};

/// The one TOTP code the fixture's factor source accepts.
const TOTP: &str = "123456";

/// The fixture's password: strong enough for the kernel's strength rules.
const PASSWORD: &str = "CorrectHorse1!";

/// The signing secret the fixture's managers share (test-only, long enough
/// for `SessionConfig::new`'s floor).
const SECRET: &str = "a-test-signing-secret-of sufficient length for the HS256 profile";

/// The issuer the fixture's managers stamp and check.
const ISSUER: &str = "kirino-test";

/// The fixture account.
const ALICE: &str = "alice@example.test";
/// The fixture account with a second factor enrolled.
const BOB: &str = "bob@example.test";

/// The sign-in side of the world: whose secret is which, and what their
/// factors are. The handlers never see this; the pipeline and `unlock` do.
struct Users {
    passwords: Mutex<HashMap<String, String>>,
    factors: Mutex<HashMap<String, Vec<Factor>>>,
}

impl Users {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            passwords: Mutex::new(HashMap::new()),
            factors: Mutex::new(HashMap::new()),
        })
    }

    fn add(self: &Arc<Self>, account: &str, password: &str) {
        self.passwords.lock().unwrap().insert(
            account.to_owned(),
            hash_password(password).expect("hash the fixture password"),
        );
    }

    fn enroll(self: &Arc<Self>, account: &str) {
        self.factors
            .lock()
            .unwrap()
            .insert(account.to_owned(), vec![Factor::Otp]);
    }
}

#[async_trait::async_trait]
impl CredentialVerifier for Users {
    async fn verify_password(&self, account: &str, secret: &str) -> Result<CredentialVerdict> {
        let hash = self.passwords.lock().unwrap().get(account).cloned();
        let Some(hash) = hash else {
            // The pipeline pays the dummy cost for `UnknownAccount` itself.
            return Ok(CredentialVerdict::UnknownAccount);
        };
        Ok(if verify_password(secret, &hash)? {
            CredentialVerdict::Verified
        } else {
            CredentialVerdict::WrongSecret
        })
    }

    async fn set_password(
        &self,
        account: &str,
        password_hash: &str,
        _state: &PasswordState,
    ) -> Result<()> {
        self.passwords
            .lock()
            .unwrap()
            .insert(account.to_owned(), password_hash.to_owned());
        Ok(())
    }
}

#[async_trait::async_trait]
impl FactorSource for Users {
    async fn enabled_factors(&self, account: &str) -> Result<Vec<Factor>> {
        Ok(self
            .factors
            .lock()
            .unwrap()
            .get(account)
            .cloned()
            .unwrap_or_default())
    }

    async fn verify_factor(&self, _account: &str, factor: &Presented, proof: &str) -> Result<bool> {
        Ok(matches!(factor, Presented::Otp) && proof == TOTP)
    }
}

/// One test's world: the mounted router and the pieces the assertions read.
struct Fixture {
    router: Router,
    store: Arc<InMemoryServerSessionStore>,
    tokens: Arc<TokenManager>,
}

impl Fixture {
    fn with(users: &Arc<Users>) -> Self {
        let store = Arc::new(InMemoryServerSessionStore::new());
        let tokens = Arc::new(TokenManager::new(
            kirino_session::SessionConfig::new(SECRET).with_issuer(ISSUER),
        ));
        let pipeline = LoginPipeline::builder(users.clone())
            .mfa(
                MfaRequirement::WhenEnrolled,
                users.clone(),
                Arc::new(MemoryConsumableStore::<JourneyRecord>::new()),
                chrono::Duration::minutes(5),
            )
            .acr_scale(kirino::auth::mfa::AcrScale::default())
            .build();
        let state = Arc::new(
            AuthState::new(
                pipeline,
                TokenManager::new(kirino_session::SessionConfig::new(SECRET).with_issuer(ISSUER)),
                store.clone(),
                900,
                ISSUER,
            )
            .with_unlock(users.clone()),
        );
        Self {
            router: router(state),
            store,
            tokens,
        }
    }

    /// A bearer token the fixture's manager will accept for `subject`.
    fn token(&self, subject: &str, session: Option<&str>) -> String {
        let claims = kirino_session::TokenClaims::new(
            uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, subject.as_bytes()),
            subject.to_owned(),
            kirino_session::TokenType::Access,
            900,
            ISSUER,
        );
        let claims = match session {
            Some(id) => claims.with_session(id),
            None => claims,
        };
        self.tokens.sign(&claims).expect("sign a fixture token")
    }
}

async fn send(router: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("the router answers");
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read the response body")
        .to_vec();
    (status, headers, body)
}

async fn post_json(router: &Router, path: &str, body: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    send(
        router,
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .expect("build the request"),
    )
    .await
}

async fn get(router: &Router, path: &str, bearer: Option<&str>) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder().method("GET").uri(path);
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let (status, _headers, body) = send(
        router,
        request.body(Body::empty()).expect("build the request"),
    )
    .await;
    (status, body)
}

fn body_json(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).expect("the body is JSON")
}

/// MUT:handlers-route-mount — all six routes reach THEIR handler, proven by
/// what each handler does rather than by "something answered": a decoy
/// wired to a real path is a live mutant (an earlier version of this probe
/// accepted a `500` on `/unlock`), so every path is asserted through the
/// answer only its own handler produces.
#[tokio::test]
async fn every_route_is_mounted_to_its_own_handler() {
    let users = Users::new();
    users.add(ALICE, PASSWORD);
    users.add(BOB, PASSWORD);
    users.enroll(BOB);
    let fixture = Fixture::with(&users);

    // login → its own mapping: the refusal envelope, not a bare status.
    let (status, _headers, body) = post_json(
        &fixture.router,
        routes::LOGIN,
        &format!(r#"{{"address":"{ALICE}","password":"WrongPassword1!"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "login");
    assert_eq!(body_json(&body)["code_path"], "Auth.InvalidCredentials");

    // login/begin → parks a journey: only the password step can answer this.
    let (status, _headers, _body) = post_json(
        &fixture.router,
        routes::LOGIN_STEP,
        &format!(r#"{{"address":"{BOB}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "login/begin");
    let (status, _headers, body) = post_json(
        &fixture.router,
        routes::LOGIN,
        &format!(r#"{{"address":"{BOB}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let pending = body_json(&body)["pending_token"]
        .as_str()
        .expect("the parked login's token")
        .to_owned();

    // login/continue → its own mapping: a wrong code is the factor refusal.
    let (status, _headers, body) = post_json(
        &fixture.router,
        routes::CONTINUE_LOGIN,
        &format!(r#"{{"pending_token":"{pending}","factor":"otp","proof":"000000"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "login/continue");
    assert_eq!(body_json(&body)["code_path"], "Auth.SecondFactorInvalid");

    // logout → its own answer: no bearer is the session refusal, and with a
    // live one it is 204 (proven separately, but the refusal is what pins
    // that THIS handler ran).
    let (status, _headers, body) = send(
        &fixture.router,
        Request::builder()
            .method("POST")
            .uri(routes::LOGOUT)
            .body(Body::empty())
            .expect("build the request"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "logout");
    assert_eq!(body_json(&body)["code_path"], "Auth.SessionInvalid");

    // whoami → its own answer: 401 without a token, 200 with one.
    let (status, body) = get(&fixture.router, routes::WHOAMI, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "whoami");
    assert_eq!(body_json(&body)["code_path"], "Auth.SessionInvalid");
    let (status, _body) = get(
        &fixture.router,
        routes::WHOAMI,
        Some(&fixture.token(ALICE, None)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "whoami with a token");

    // unlock → its own answer: the right proof is 204, the wrong one 409.
    let (status, _headers, _body) = post_json(
        &fixture.router,
        routes::UNLOCK,
        &format!(r#"{{"address":"{ALICE}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "unlock, right password");
    let (status, _headers, body) = post_json(
        &fixture.router,
        routes::UNLOCK,
        &format!(r#"{{"address":"{ALICE}","password":"wrong"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "unlock, wrong password");
    assert_eq!(body_json(&body)["code_path"], "Auth.MailboxLocked");

    // The other half: the mount is those six paths, not everything asked.
    let (status, _body) = get(&fixture.router, "/api/auth/nope", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _headers, _body) = post_json(&fixture.router, routes::WHOAMI, "{}").await;
    assert_eq!(
        status,
        StatusCode::METHOD_NOT_ALLOWED,
        "whoami answers GET, not POST"
    );
}

/// End to end, the happy path: a granted sign-in answers the outcome shape
/// AND the bearer token that `whoami` then resolves to the same account.
#[tokio::test]
async fn a_granted_login_answers_the_token_whoami_reads() {
    let users = Users::new();
    users.add(ALICE, PASSWORD);
    let fixture = Fixture::with(&users);

    let (status, headers, body) = post_json(
        &fixture.router,
        routes::LOGIN,
        &format!(r#"{{"address":"{ALICE}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body_json(&body)["outcome"],
        "granted",
        "{:?}",
        body_json(&body)
    );

    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .expect("the grant carries a bearer token");
    let (status, body) = get(&fixture.router, routes::WHOAMI, Some(token)).await;
    assert_eq!(status, StatusCode::OK);
    let me = body_json(&body);
    assert_eq!(me["username"], ALICE, "{me}");
    assert_eq!(me["subject"].as_str().map(str::len), Some(36));
}

/// End to end, the refusal path: a wrong password answers the vocabulary's
/// own status and envelope, and the prose stays opaque about which half.
#[tokio::test]
async fn a_wrong_password_answers_the_refusal_envelope() {
    let users = Users::new();
    users.add(ALICE, PASSWORD);
    let fixture = Fixture::with(&users);

    let (status, _headers, body) = post_json(
        &fixture.router,
        routes::LOGIN,
        &format!(r#"{{"address":"{ALICE}","password":"WrongPassword1!"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let body = body_json(&body);
    assert_eq!(body["code_path"], "Auth.InvalidCredentials", "{body}");
    assert_eq!(body["http_status"], 401, "{body}");
    assert_eq!(body["prose"], "authentication failed", "{body}");
}

/// `whoami` never 200s an unverified identity: a missing and an unparsable
/// bearer both answer the session refusal.
#[tokio::test]
async fn whoami_refuses_without_a_verifiable_token() {
    let users = Users::new();
    let fixture = Fixture::with(&users);

    for bearer in [None, Some("not-a-token")] {
        let (status, body) = get(&fixture.router, routes::WHOAMI, bearer).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{bearer:?}");
        let body = body_json(&body);
        assert_eq!(body["code_path"], "Auth.SessionInvalid", "{body}");
        assert_eq!(body["http_status"], 401, "{body}");
    }
}

/// `logout` revokes the session record the token names: 204, and the store
/// no longer holds it.
#[tokio::test]
async fn logout_revokes_the_session_record() {
    let users = Users::new();
    let fixture = Fixture::with(&users);
    let now = chrono::Utc::now();
    fixture
        .store
        .put(&ServerSession {
            id: "session-under-test".to_owned(),
            subject: ALICE.to_owned(),
            created_at: now,
            last_seen: now,
            generation: 0,
            tokens: None,
        })
        .await
        .expect("park the session");
    assert!(
        fixture
            .store
            .get("session-under-test")
            .await
            .ok()
            .flatten()
            .is_some(),
        "the fixture session is parked"
    );

    let token = fixture.token(ALICE, Some("session-under-test"));
    let (status, _headers, _body) = send(
        &fixture.router,
        Request::builder()
            .method("POST")
            .uri(routes::LOGOUT)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("build the request"),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        fixture
            .store
            .get("session-under-test")
            .await
            .ok()
            .flatten()
            .is_none(),
        "the session is gone after logout"
    );
}

/// The mailbox unlock: the right password is 204, the wrong one the
/// `MailboxLocked` refusal — and neither mints a session.
#[tokio::test]
async fn unlock_answers_the_mailbox_proof() {
    let users = Users::new();
    users.add(ALICE, PASSWORD);
    let fixture = Fixture::with(&users);

    let (status, headers, _body) = post_json(
        &fixture.router,
        routes::UNLOCK,
        &format!(r#"{{"address":"{ALICE}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        !headers.contains_key("authorization"),
        "unlock mints nothing"
    );

    let (status, _headers, body) = post_json(
        &fixture.router,
        routes::UNLOCK,
        &format!(r#"{{"address":"{ALICE}","password":"not-the-password"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body_json(&body)["code_path"], "Auth.MailboxLocked");
}

/// The parked journey, end to end: an enrolled account's password answers
/// `needs_factor` + a pending token; a wrong code is the factor refusal; the
/// right one grants and mints.
#[tokio::test]
async fn the_parked_journey_parks_then_grants() {
    let users = Users::new();
    users.add(BOB, PASSWORD);
    users.enroll(BOB);
    let fixture = Fixture::with(&users);

    let park = format!(r#"{{"address":"{BOB}","password":"{PASSWORD}"}}"#);
    let (status, _headers, body) = post_json(&fixture.router, routes::LOGIN, &park).await;
    assert_eq!(status, StatusCode::OK);
    let body = body_json(&body);
    assert_eq!(body["outcome"], "needs_factor", "{body}");
    assert_eq!(body["missing"][0], "otp", "{body}");
    let pending = body["pending_token"]
        .as_str()
        .expect("a parked login carries its token")
        .to_owned();

    // A wrong code: the journey refuses it (and hands a retry token back).
    let (status, _headers, body) = post_json(
        &fixture.router,
        routes::LOGIN_STEP,
        &format!(r#"{{"pending_token":"{pending}","factor":"otp","proof":"000000"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(&body)["code_path"], "Auth.SecondFactorInvalid");

    // Park a fresh journey and present the right code.
    let (_, _, body) = post_json(&fixture.router, routes::LOGIN, &park).await;
    let pending = body_json(&body)["pending_token"]
        .as_str()
        .expect("a parked login carries its token")
        .to_owned();
    let (status, headers, body) = post_json(
        &fixture.router,
        routes::CONTINUE_LOGIN,
        &format!(r#"{{"pending_token":"{pending}","factor":"otp","proof":"{TOTP}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_json(&body)["outcome"], "granted");
    assert!(
        headers.contains_key("authorization"),
        "the completed journey carries its token"
    );
}

/// A malformed or incomplete body is the extractor's rejection, not a
/// handler's 500 — the pipeline is never reached.
#[tokio::test]
async fn a_malformed_body_never_reaches_the_pipeline() {
    let users = Users::new();
    let fixture = Fixture::with(&users);
    let (status, _headers, _body) = post_json(
        &fixture.router,
        routes::LOGIN,
        r#"{"address":"alice@example.test"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

/// The refusal envelope's status and the response's status are one fact:
/// `refusal` never lets the body claim a different number from the line.
#[test]
fn the_envelope_status_is_the_response_status() {
    for code in [
        AuthErrorCode::InvalidCredentials,
        AuthErrorCode::TooManyAttempts,
        AuthErrorCode::PasswordWeak,
        AuthErrorCode::AuthFacilityUnavailable,
    ] {
        let response = refusal(AuthError::new(code, "probe"));
        assert_eq!(response.status().as_u16(), code.http_status(), "{code:?}");
    }
    // A number outside HTTP's range is a 500, never passed through: a
    // `from_u16`-only implementation answers `999` here, because the
    // constructor accepts any `u16`.
    for out_of_range in [0u16, 99, 600, 999, 65535] {
        assert_eq!(
            status_of(out_of_range).as_u16(),
            500,
            "{out_of_range} is not an HTTP status"
        );
    }
    for in_range in [100u16, 200, 401, 429, 500, 599] {
        assert_eq!(
            status_of(in_range).as_u16(),
            in_range,
            "{in_range} is an HTTP status and must pass through"
        );
    }
}
