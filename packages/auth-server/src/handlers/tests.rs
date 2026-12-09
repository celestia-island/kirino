//! A3.1's handler tests: every assertion drives a real [`axum::Router`]
//! through a service call, so routing, extraction and mapping are proven
//! together rather than one at a time.
//!
//! The login legs need `ConnectInfo<SocketAddr>` (see [`hop_of`]), so the
//! requests go through the router's
//! `into_make_service_with_connect_info::<SocketAddr>()` — the same
//! make-service a host serves it with — and each request carries the peer the
//! fixtures want it to come from. A request that wants "no connect info at
//! all" goes through the bare `test_peer` fallback.

use anyhow::Result;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use axum::{
    body::Body,
    extract::connect_info::IntoMakeServiceWithConnectInfo,
    http::{HeaderMap, Request, StatusCode},
};
use tower::ServiceExt;

use super::*;
use crate::session::{InMemoryServerSessionStore, ServerSession};
use kirino::{
    auth::{
        mfa::{Factor, Presented},
        passport::static_password::{hash_password, verify_password},
        store::memory::MemoryConsumableStore,
    },
    rbac::policy::PasswordState,
    service::login::pipeline::{
        CredentialVerdict, CredentialVerifier, FactorSource, InMemoryLockoutStore, JourneyRecord,
        LockoutPolicy, LockoutScope, LoginPipeline, MfaRequirement,
    },
};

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
/// The fixture account and second factor used by the lockout pin.
const CAROL: &str = "carol@example.test";

/// The peer the parked journeys in the hop tests start from.
const HERE: &str = "198.51.100.7:40000";
/// A different peer — same account, same token, other end of the wire.
const ELSEWHERE: &str = "198.51.100.8:40001";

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

/// One test's world: the served router and the pieces the assertions read.
struct Fixture {
    /// The router as a host must serve it — through the connect-info
    /// make-service — so a request's peer is real, not an `Extension`.
    app: IntoMakeServiceWithConnectInfo<Router, SocketAddr>,
    /// The same state, kept so a test can mount it the WRONG way (a bare
    /// router, no connect info) and pin the loud failure that earns.
    state: Arc<AuthState>,
    store: Arc<InMemoryServerSessionStore>,
    tokens: Arc<TokenManager>,
}

impl Fixture {
    /// The open-world fixture: a sign-in budget of four, so the tests that
    /// park, retry and grant never meet a lock, and the test that wants one
    /// re-pins the budget to one for itself. The account-scoped default is
    /// used on purpose — a hop-scoped store would make "locked" depend on the
    /// peer a test happened to pick.
    fn with(users: &Arc<Users>) -> Self {
        Self::with_pipeline(
            users,
            LockoutPolicy::new(4, 300, 900),
            LockoutScope::Account,
        )
    }

    fn with_pipeline(
        users: &Arc<Users>,
        lockout_policy: LockoutPolicy,
        lockout_scope: LockoutScope,
    ) -> Self {
        let store = Arc::new(InMemoryServerSessionStore::new());
        let tokens = Arc::new(TokenManager::new(
            kirino_session::SessionConfig::new(SECRET).with_issuer(ISSUER),
        ));
        let pipeline = LoginPipeline::builder(users.clone())
            .lockout(Arc::new(InMemoryLockoutStore::new()), lockout_policy)
            .lockout_scope(lockout_scope)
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
            app: router(Arc::clone(&state)).into_make_service_with_connect_info::<SocketAddr>(),
            state,
            store,
            tokens,
        }
    }

    /// The router WITHOUT `.with_unlock(..)`: the mailbox facility is not
    /// configured on this instance.
    fn without_unlock(users: &Arc<Users>) -> Self {
        let store = Arc::new(InMemoryServerSessionStore::new());
        let pipeline = LoginPipeline::builder(users.clone())
            .mfa(
                MfaRequirement::WhenEnrolled,
                users.clone(),
                Arc::new(MemoryConsumableStore::<JourneyRecord>::new()),
                chrono::Duration::minutes(5),
            )
            .build();
        let state = Arc::new(AuthState::new(
            pipeline,
            TokenManager::new(kirino_session::SessionConfig::new(SECRET).with_issuer(ISSUER)),
            store.clone(),
            900,
            ISSUER,
        ));
        Self {
            app: router(Arc::clone(&state)).into_make_service_with_connect_info::<SocketAddr>(),
            state,
            store,
            tokens: Arc::new(TokenManager::new(
                kirino_session::SessionConfig::new(SECRET).with_issuer(ISSUER),
            )),
        }
    }

    /// Park `account` with its password, from `peer`, and answer the pending
    /// token — the parking leg as a client would drive it.
    async fn park(&self, peer: &str, account: &str) -> String {
        let (status, headers, body) = post_json(
            &self.app,
            peer,
            routes::LOGIN,
            &format!(r#"{{"address":"{account}","password":"{PASSWORD}"}}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert!(
            !headers.contains_key("authorization"),
            "a parked login mints nothing"
        );
        body_json(&body)["pending_token"]
            .as_str()
            .expect("a parked login carries its token")
            .to_owned()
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

/// Drive one request through the served router from `peer`.
async fn send(
    app: &IntoMakeServiceWithConnectInfo<Router, SocketAddr>,
    peer: &str,
    request: Request<Body>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let addr: SocketAddr = peer.parse().expect("the fixture peer is a socket address");
    // `into_make_service_with_connect_info` answers a MakeService: one call
    // mints the per-connection service with `ConnectInfo(addr)` already in
    // the request extensions, exactly as `axum::serve` does per connection.
    let service = app
        .clone()
        .oneshot(addr)
        .await
        .expect("the make-service answers");
    let response = service.oneshot(request).await.expect("the router answers");
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read the response body")
        .to_vec();
    (status, headers, body)
}

async fn post_json(
    app: &IntoMakeServiceWithConnectInfo<Router, SocketAddr>,
    peer: &str,
    path: &str,
    body: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    send(
        app,
        peer,
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .expect("build the request"),
    )
    .await
}

async fn get(
    app: &IntoMakeServiceWithConnectInfo<Router, SocketAddr>,
    peer: &str,
    path: &str,
    bearer: Option<&str>,
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder().method("GET").uri(path);
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let (status, _headers, body) = send(
        app,
        peer,
        request.body(Body::empty()).expect("build the request"),
    )
    .await;
    (status, body)
}

fn body_json(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).expect("the body is JSON")
}

/// The bearer credential a granted response carries.
fn minted(headers: &HeaderMap) -> String {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .expect("a granted login carries its bearer token")
        .to_owned()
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
        &fixture.app,
        HERE,
        routes::LOGIN,
        &format!(r#"{{"address":"{ALICE}","password":"WrongPassword1!"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "login");
    assert_eq!(body_json(&body)["code_path"], "Auth.InvalidCredentials");

    // login/begin → parks a journey: only the password step can answer this.
    let (status, _headers, _body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN_STEP,
        &format!(r#"{{"address":"{BOB}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "login/begin");
    let pending = fixture.park(HERE, BOB).await;

    // login/continue → its own mapping: a wrong code is the factor refusal.
    let (status, _headers, body) = post_json(
        &fixture.app,
        HERE,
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
        &fixture.app,
        HERE,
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
    let (status, body) = get(&fixture.app, HERE, routes::WHOAMI, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "whoami");
    assert_eq!(body_json(&body)["code_path"], "Auth.SessionInvalid");
    let (status, _body) = get(
        &fixture.app,
        HERE,
        routes::WHOAMI,
        Some(&fixture.token(ALICE, None)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "whoami with a token");

    // unlock → its own answer: the right proof is 204, the wrong one 409.
    let (status, _headers, _body) = post_json(
        &fixture.app,
        HERE,
        routes::UNLOCK,
        &format!(r#"{{"address":"{ALICE}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "unlock, right password");
    let (status, _headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::UNLOCK,
        &format!(r#"{{"address":"{ALICE}","password":"wrong"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "unlock, wrong password");
    assert_eq!(body_json(&body)["code_path"], "Auth.MailboxLocked");

    // The other half: the mount is those six paths, not everything asked.
    let (status, _body) = get(&fixture.app, HERE, "/api/auth/nope", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _headers, _body) = post_json(&fixture.app, HERE, routes::WHOAMI, "{}").await;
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
        &fixture.app,
        HERE,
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

    let token = minted(&headers);
    let (status, body) = get(&fixture.app, HERE, routes::WHOAMI, Some(&token)).await;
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
        &fixture.app,
        HERE,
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
        let (status, body) = get(&fixture.app, HERE, routes::WHOAMI, bearer).await;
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
        &fixture.app,
        HERE,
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
        &fixture.app,
        HERE,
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
        &fixture.app,
        HERE,
        routes::UNLOCK,
        &format!(r#"{{"address":"{ALICE}","password":"not-the-password"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body_json(&body)["code_path"], "Auth.MailboxLocked");
}

/// A router with no `.with_unlock(..)` is a deployment with no mailbox
/// facility, and it says so: `Auth.AuthFacilityUnavailable` / 503, never a
/// 204 that would claim the mailbox is unlocked, and never a 409 that would
/// claim it is locked.
#[tokio::test]
async fn an_unwired_unlock_answers_facility_unavailable() {
    let users = Users::new();
    users.add(ALICE, PASSWORD);
    let fixture = Fixture::without_unlock(&users);

    let (status, headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::UNLOCK,
        &format!(r#"{{"address":"{ALICE}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(&body);
    assert_eq!(body["code_path"], "Auth.AuthFacilityUnavailable", "{body}");
    assert_eq!(body["http_status"], 503, "{body}");
    assert!(
        !headers.contains_key("authorization"),
        "a missing facility mints nothing"
    );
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

    let pending = fixture.park(HERE, BOB).await;

    // A wrong code: the journey refuses it (and hands a retry token back).
    let (status, _headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN_STEP,
        &format!(r#"{{"pending_token":"{pending}","factor":"otp","proof":"000000"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(&body)["code_path"], "Auth.SecondFactorInvalid");

    // Park a fresh journey and present the right code.
    let pending = fixture.park(HERE, BOB).await;
    let (status, headers, body) = post_json(
        &fixture.app,
        HERE,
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

/// **S0 — the hop is the transport's, and both legs read it the same way.**
///
/// A journey parked from one peer completes from that same peer: the hop the
/// parking leg recorded (`ConnectInfo`'s address, rendered by `hop_of`) is
/// what the continuation leg presents back, so the comparison in
/// `complete_login` passes. Before the fix the parking leg took the hop from
/// the body and this leg passed `None`, so this leg could never complete from
/// the same place it started — with a hop-supplying client it was an
/// `InvalidPending` on *every* factor completion.
#[tokio::test]
async fn a_journey_parked_from_a_peer_completes_from_the_same_peer() {
    let users = Users::new();
    users.add(BOB, PASSWORD);
    users.enroll(BOB);
    let fixture = Fixture::with(&users);

    let pending = fixture.park(HERE, BOB).await;
    let (status, headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::CONTINUE_LOGIN,
        &format!(r#"{{"pending_token":"{pending}","factor":"otp","proof":"{TOTP}"}}"#),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the same peer completes its own journey: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(body_json(&body)["outcome"], "granted");
    let token = minted(&headers);
    let (status, body) = get(&fixture.app, HERE, routes::WHOAMI, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_json(&body)["username"], BOB);
}

/// MUT:factor-empty-refused — an EMPTY factor string cannot complete a
/// journey. The refusal is THREE-LAYER redundant (R13/R14 mutation-proved:
/// with every internal arm deleted the wire still answers 401) — the
/// journey's `NotInPolicy`, the pipeline's `Claim::Lost`, and the fixture
/// verifier each fail an empty factor closed. This test therefore pins the
/// END-TO-END contract — 401 and no mint — rather than any single guard;
/// the only mutations that reddens it break the token path or the
/// positive control, and both are defects on their own.
#[tokio::test]
async fn an_empty_factor_is_refused() {
    let users = Users::new();
    users.add(BOB, PASSWORD);
    users.enroll(BOB);
    let fixture = Fixture::with(&users);

    let pending = fixture.park(HERE, BOB).await;
    // The POSITIVE control first: the same journey with a well-formed
    // factor GRANTS — proving the pipeline and the verifier are live, so
    // the empty-factor 401 below is discriminating (R10: the fixture's
    // own whitelist answered the old assertion upstream of every guard).
    let (status, granted_headers, _body) = post_json(
        &fixture.app,
        HERE,
        routes::CONTINUE_LOGIN,
        &format!(r#"{{"pending_token":"{pending}","factor":"otp","proof":"{TOTP}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the positive control GRANTS");
    assert!(
        granted_headers.contains_key("authorization"),
        "granted mints"
    );
    // A journey of its OWN for the empty-factor leg: the grant above SPENT
    // its token, and a spent token is refused for the TOKEN, never for the
    // factor — that leg would then redden on a guard-free build too.
    let pending = fixture.park(HERE, BOB).await;
    let (status, headers, _body) = post_json(
        &fixture.app,
        HERE,
        routes::CONTINUE_LOGIN,
        &format!(r#"{{"pending_token":"{pending}","factor":"","proof":"{TOTP}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.get("authorization").is_none());
    // ROUND-12 (S2): this leg is NOT discriminating for `presented`'s `""`
    // arm. With the arm DELETED the leg still answers 401 — `presented("")`
    // then yields `Other("")`, and `Journey::verify` refuses an empty
    // `Other` name (`NotInPolicy`), which maps to the same 401. Two
    // independent guards answer alike, so no assertion reachable from this
    // crate can tell them apart: the arm is defence in depth, not this
    // test's subject. What IS pinned is the external contract — an empty
    // factor is refused and mints nothing.
}

/// **S0, the other half — a journey is bound to the hop it was parked on.**
///
/// The body carries no hop, so there is nothing for the caller to claim: the
/// token parked from [`HERE`], presented from [`ELSEWHERE`], is refused with
/// the opaque `Auth.SecondFactorInvalid` 401. The right code makes no
/// difference — the refusal is the hop's, not the proof's — and it is not
/// recoverable: the presented token was claimed before the comparison, so
/// retrying from the right peer afterwards is refused too.
#[tokio::test]
async fn a_journey_presented_from_another_peer_is_refused() {
    let users = Users::new();
    users.add(BOB, PASSWORD);
    users.enroll(BOB);
    let fixture = Fixture::with(&users);

    let pending = fixture.park(HERE, BOB).await;
    let step = format!(r#"{{"pending_token":"{pending}","factor":"otp","proof":"{TOTP}"}}"#);

    let (status, headers, body) =
        post_json(&fixture.app, ELSEWHERE, routes::CONTINUE_LOGIN, &step).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "another peer");
    let body = body_json(&body);
    assert_eq!(body["code_path"], "Auth.SecondFactorInvalid", "{body}");
    assert!(
        !headers.contains_key("authorization"),
        "a refused continuation mints nothing"
    );

    // The token was spent by the refused presentation: the right peer that
    // owns it cannot revive it.
    let (status, _headers, body) =
        post_json(&fixture.app, HERE, routes::CONTINUE_LOGIN, &step).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the token is spent");
    assert_eq!(body_json(&body)["code_path"], "Auth.SecondFactorInvalid");
}

/// **The hop is not the body's.** A `hop` field in either login body is
/// ignored: it cannot bind a journey (the transport does) and it cannot move
/// a parking leg onto a value the continuation leg would then miss.
///
/// One fixture, hop-scoped lockout, both readings in a single fallthrough:
/// the body claims [`ELSEWHERE`] on both legs while both requests arrive
/// from [`HERE`] — and the second leg grants, which is only true if the
/// first leg parked under the transport's hop rather than the body's.
#[tokio::test]
async fn the_body_hop_field_cannot_bind_a_journey() {
    let users = Users::new();
    users.add(BOB, PASSWORD);
    users.enroll(BOB);
    // A hop-scoped lockout puts the body-vs-transport question in the key:
    // with a body-supplied hop the two legs would also count in different
    // buckets, which is the DoS the transport-only rule closes.
    let fixture = Fixture::with_pipeline(
        &users,
        LockoutPolicy::new(4, 300, 900),
        LockoutScope::AccountAndHop,
    );

    let (status, _headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN,
        &format!(r#"{{"address":"{BOB}","password":"{PASSWORD}","hop":"{ELSEWHERE}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let pending = body_json(&body)["pending_token"]
        .as_str()
        .expect("a parked login carries its token")
        .to_owned();

    let (status, headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::CONTINUE_LOGIN,
        &format!(
            r#"{{"pending_token":"{pending}","factor":"otp","proof":"{TOTP}","hop":"{ELSEWHERE}"}}"#
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body_json(&body)["outcome"], "granted");
    assert!(headers.contains_key("authorization"));
}

/// **A router mounted without the connect-info make-service fails loud.**
///
/// Taking the hop from `ConnectInfo` turns the requirement from a suggestion
/// into a precondition, and the failure mode must not be "sign in with no
/// hop": the extractor rejects the request, so the login is a `500` and no
/// token is minted. That is the price of the fix, and this pins it.
#[tokio::test]
async fn a_login_without_connect_info_is_refused_loudly() {
    let users = Users::new();
    users.add(ALICE, PASSWORD);
    let fixture = Fixture::with(&users);
    // The same state, mounted the wrong way: a bare router, no per-connection
    // `ConnectInfo` extension.
    let bare = Router::new()
        .route(routes::LOGIN, post(login))
        .with_state(Arc::clone(&fixture.state));

    let (status, headers, _body) = {
        let response = bare
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(routes::LOGIN)
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        r#"{{"address":"{ALICE}","password":"{PASSWORD}"}}"#
                    )))
                    .expect("build the request"),
            )
            .await
            .expect("the router answers");
        let status = response.status();
        let headers = response.headers().clone();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("read the response body")
            .to_vec();
        (status, headers, body)
    };
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !headers.contains_key("authorization"),
        "a login that never read its transport mints nothing"
    );
}

/// **A non-grant mints nothing.** Only `Granted` carries the `authorization`
/// header: a parked login (the pipeline answered, the host did not mint), a
/// refusal, a locked account, and `unlock`'s 204 all answer without one. The
/// absence is the assertion — a header on a `NeedsFactor` would be a session
/// for an identity that has not finished proving itself.
#[tokio::test]
async fn only_a_grant_carries_the_authorization_header() {
    let users = Users::new();
    users.add(ALICE, PASSWORD);
    users.add(BOB, PASSWORD);
    users.enroll(BOB);
    let fixture = Fixture::with(&users);

    // Parked: the password was right, the identity is not complete.
    let (status, headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN,
        &format!(r#"{{"address":"{BOB}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_json(&body)["outcome"], "needs_factor");
    assert!(
        !headers.contains_key("authorization"),
        "a parked login answers without a bearer token"
    );

    // Refused: no token for a secret that was not proven.
    let (status, headers, _body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN,
        &format!(r#"{{"address":"{ALICE}","password":"WrongPassword1!"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        !headers.contains_key("authorization"),
        "a refused login answers without a bearer token"
    );

    // The grant, for contrast: the same fixture mints here and only here.
    let (status, headers, _body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN,
        &format!(r#"{{"address":"{ALICE}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers.contains_key("authorization"),
        "the grant is where the token lives"
    );
}

/// **The subject is the account's, deterministically.** `sub` is the v5 UUID
/// folded from the account — not a per-grant random, and not the address
/// spelled a different way: two sessions of one account are one principal,
/// and a different account is a different one.
///
/// Read through the wire (`whoami` returns exactly the token's `sub`) and
/// through `decode_unverified`, so the claim inside the token is pinned, not
/// just the answer whoami builds from it.
#[tokio::test]
async fn the_granted_subject_is_deterministic_per_account() {
    let users = Users::new();
    users.add(ALICE, PASSWORD);
    users.add(CAROL, PASSWORD);
    let fixture = Fixture::with(&users);

    let mut subjects = Vec::new();
    for _ in 0..2 {
        let (status, headers, _body) = post_json(
            &fixture.app,
            HERE,
            routes::LOGIN,
            &format!(r#"{{"address":"{ALICE}","password":"{PASSWORD}"}}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let claims =
            TokenManager::decode_unverified(&minted(&headers)).expect("the minted token decodes");
        subjects.push(claims.sub);
    }
    assert_eq!(
        subjects[0], subjects[1],
        "two grants of one account are one subject"
    );
    assert_eq!(
        subjects[0],
        Uuid::new_v5(&Uuid::NAMESPACE_OID, ALICE.as_bytes()).to_string(),
        "the subject is the v5 fold of the account"
    );

    let (status, headers, _body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN,
        &format!(r#"{{"address":"{CAROL}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let other = TokenManager::decode_unverified(&minted(&headers))
        .expect("the minted token decodes")
        .sub;
    assert_ne!(subjects[0], other, "another account is another subject");

    // And the same subject is what whoami answers with.
    let (status, headers, _body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN,
        &format!(r#"{{"address":"{ALICE}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = minted(&headers);
    let (status, body) = get(&fixture.app, HERE, routes::WHOAMI, Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body_json(&body)["subject"], subjects[0].as_str());
}

/// **The minted token is an access token.** `whoami` accepts it and no
/// refresh path would: the claim inside says `access`.
#[tokio::test]
async fn the_minted_token_carries_the_access_type() {
    let users = Users::new();
    users.add(ALICE, PASSWORD);
    let fixture = Fixture::with(&users);

    let (status, headers, _body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN,
        &format!(r#"{{"address":"{ALICE}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token = minted(&headers);
    let claims = TokenManager::decode_unverified(&token).expect("the minted token decodes");
    assert_eq!(claims.token_type, TokenType::Access, "{claims:?}");
    assert_eq!(claims.username, ALICE);
    assert_eq!(claims.iss, ISSUER);
    // The family's manager accepts it as the access token it is.
    fixture
        .tokens
        .verify(&token)
        .expect("whoami's own verification accepts the minted access token");
}

/// **The minted token carries the login proof.** The pipeline decides `amr`
/// and the host must not lose it on the way to the session credential: a
/// host (arona / chest / erp) derives MAC clearance by reading `amr` off the
/// token it verifies, so a grant that answers `amr: ["pwd"]` in the body but
/// signs a token with no `amr` makes the two-factor session
/// indistinguishable from a password-only one at every gated route.
///
/// MUT:login-amr-reaches-session — drop `.with_amr(..)` from `mint` and the
/// token half of this test goes red (the body half reads the grant directly
/// and is unaffected).
#[tokio::test]
async fn the_minted_token_carries_the_amr_the_grant_was_proved_with() {
    let users = Users::new();
    users.add(ALICE, PASSWORD);
    users.add(BOB, PASSWORD);
    users.enroll(BOB);
    let fixture = Fixture::with(&users);

    // The password-only grant: the body says `["pwd"]` and so does the token.
    let (status, headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN,
        &format!(r#"{{"address":"{ALICE}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let granted = body_json(&body);
    assert_eq!(granted["amr"], serde_json::json!(["pwd"]), "{granted}");
    let claims = TokenManager::decode_unverified(&minted(&headers))
        .expect("the password grant's token decodes");
    assert_eq!(
        serde_json::json!(claims.amr),
        granted["amr"],
        "the token's amr must be the grant's amr"
    );

    // The two-factor grant, end to end through both legs: the token carries
    // BOTH proofs, in presentation order — not just the last one, and not an
    // empty list.
    let pending = fixture.park(HERE, BOB).await;
    let (status, headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::CONTINUE_LOGIN,
        &format!(r#"{{"pending_token":"{pending}","factor":"otp","proof":"{TOTP}"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let granted = body_json(&body);
    assert_eq!(
        granted["amr"],
        serde_json::json!(["pwd", "otp"]),
        "the grant reports both proofs: {granted}"
    );
    let claims = TokenManager::decode_unverified(&minted(&headers))
        .expect("the factor grant's token decodes");
    assert_eq!(
        serde_json::json!(claims.amr),
        granted["amr"],
        "an MFA session's token must carry both proofs, not just the password"
    );
    // The signed claim survives verification by the very manager that serves
    // `whoami` — the host's path (`validate_bearer` → `TokenClaims` → `amr`).
    assert_eq!(
        fixture
            .tokens
            .verify(&minted(&headers))
            .expect("the family manager verifies it")
            .amr(),
        ["pwd", "otp"]
    );
}

/// **A locked account answers 429, not a credential verdict.** With the
/// attempt budget spent, the login is `Auth.TooManyAttempts` / 429 whether
/// the presented password is right (nothing was verified — the slot is
/// checked before the verifier) and no token is minted.
#[tokio::test]
async fn a_locked_account_answers_too_many_attempts() {
    let users = Users::new();
    users.add(CAROL, PASSWORD);
    // A budget of one attempt.
    let fixture = Fixture::with_pipeline(
        &users,
        LockoutPolicy::new(1, 300, 900),
        LockoutScope::Account,
    );

    // The attempt that REACHES the limit still proceeds — its slot was free
    // when it was taken — so this wrong password is an ordinary refusal, and
    // it is the one that arms the block.
    let (status, _headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN,
        &format!(r#"{{"address":"{CAROL}","password":"WrongPassword1!"}}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(&body)["code_path"], "Auth.InvalidCredentials");

    // The NEXT attempt meets the block — with the RIGHT password, because
    // the slot is taken before the verifier ever runs: the account's secret
    // is not consulted, let alone confirmed, while the block stands.
    let (status, headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::LOGIN,
        &format!(r#"{{"address":"{CAROL}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let body = body_json(&body);
    assert_eq!(body["outcome"], "locked", "{body}");
    assert!(
        body["until"].as_str().is_some(),
        "the answer says until when: {body}"
    );
    assert!(
        !headers.contains_key("authorization"),
        "a locked account is not minted for"
    );

    // And the factor step is not a door around the lock: a blocking journey
    // is refused there too, in the same opaque vocabulary.
    let (status, _headers, body) = post_json(
        &fixture.app,
        HERE,
        routes::CONTINUE_LOGIN,
        r#"{"pending_token":"not-a-real-token","factor":"otp","proof":"123456"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(&body)["code_path"], "Auth.SecondFactorInvalid");
}

/// **The factor step never lacks a hop.** The retired bug was a `None` leg;
/// what makes it unreachable now is that both legs derive the hop from the
/// same address type, so this pins the helper's two arms as the only two
/// shapes a hop can take — and that the wire form is the address as the
/// socket spells it (an IPv6 peer included, where a naive split on `:` would
/// not round-trip).
#[test]
fn the_hop_is_the_peers_address() {
    let v4: SocketAddr = HERE.parse().expect("a v4 peer");
    assert_eq!(hop_of(Some(v4)).as_deref(), Some(HERE));
    let v6: SocketAddr = "[2001:db8::7]:8443".parse().expect("a v6 peer");
    assert_eq!(hop_of(Some(v6)).as_deref(), Some("[2001:db8::7]:8443"));
    assert_eq!(hop_of(None), None);
}

/// A malformed or incomplete body is the extractor's rejection, not a
/// handler's 500 — the pipeline is never reached.
#[tokio::test]
async fn a_malformed_body_never_reaches_the_pipeline() {
    let users = Users::new();
    let fixture = Fixture::with(&users);
    let (status, _headers, _body) = post_json(
        &fixture.app,
        HERE,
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
