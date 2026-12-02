use chrono::Duration;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};

use super::*;

const PASSWORD: &str = "CorrectHorse9!";
const OTHER_PASSWORD: &str = "AnotherGood1!";
const TOTP: &str = "123456";

/// `result` is a refusal of exactly this kind (the error type carries an
/// `anyhow::Error`, so it is compared by shape, not by `==`).
macro_rules! refused_with {
    ($result:expr, $pattern:pat $(if $guard:expr)?) => {
        matches!($result.as_ref(), Err($pattern) $(if $guard)?)
    };
}

/// A user table — account to Argon2id hash — that writes password state
/// through the same store the pipeline reads, the way a host would.
struct Table {
    hashes: Mutex<HashMap<String, String>>,
    states: Arc<dyn PasswordStateStore>,
}

impl Table {
    fn new(states: Arc<dyn PasswordStateStore>) -> Arc<Self> {
        Arc::new(Self {
            hashes: Mutex::new(HashMap::new()),
            states,
        })
    }

    fn add(&self, account: &str, password: &str) {
        self.hashes
            .lock()
            .unwrap()
            .insert(account.to_owned(), hash_password(password).unwrap());
    }
}

#[async_trait::async_trait]
impl CredentialVerifier for Table {
    async fn verify_password(
        &self,
        account: &str,
        secret: &str,
    ) -> anyhow::Result<CredentialVerdict> {
        let hash = self.hashes.lock().unwrap().get(account).cloned();
        let Some(hash) = hash else {
            // No dummy cost here: the pipeline pays it, once, for this verdict.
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
        state: &PasswordState,
    ) -> anyhow::Result<()> {
        self.hashes
            .lock()
            .unwrap()
            .insert(account.to_owned(), password_hash.to_owned());
        self.states.put(account, *state).await
    }
}

/// Enrolled factors per account, and the one TOTP code each accepts.
#[derive(Default)]
struct Totp {
    enrolled: Mutex<HashMap<String, Vec<Factor>>>,
    codes: Mutex<HashMap<String, String>>,
    enabled_calls: AtomicUsize,
}

impl Totp {
    fn enroll(&self, account: &str) {
        self.enrolled
            .lock()
            .unwrap()
            .insert(account.to_owned(), vec![Factor::Otp]);
        self.codes
            .lock()
            .unwrap()
            .insert(account.to_owned(), TOTP.to_owned());
    }
}

#[async_trait::async_trait]
impl FactorSource for Totp {
    async fn enabled_factors(&self, account: &str) -> anyhow::Result<Vec<Factor>> {
        self.enabled_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .enrolled
            .lock()
            .unwrap()
            .get(account)
            .cloned()
            .unwrap_or_default())
    }

    async fn verify_factor(
        &self,
        account: &str,
        factor: &Presented,
        proof: &str,
    ) -> anyhow::Result<bool> {
        Ok(matches!(factor, Presented::Otp)
            && self.codes.lock().unwrap().get(account).map(String::as_str) == Some(proof))
    }
}

/// A factor source with every factor enrolled that verifies every proof,
/// so a test can ask what the *journey* does with a factor the host would
struct Permissive;

#[async_trait::async_trait]
impl FactorSource for Permissive {
    async fn enabled_factors(&self, _account: &str) -> anyhow::Result<Vec<Factor>> {
        Ok(vec![Factor::Otp, Factor::Fido])
    }
    async fn verify_factor(
        &self,
        _account: &str,
        _factor: &Presented,
        _proof: &str,
    ) -> anyhow::Result<bool> {
        Ok(true)
    }
}

fn scale() -> AcrScale {
    AcrScale::declared([
        ("urn:c:1fa", vec![Factor::Password]),
        ("urn:c:2fa", vec![Factor::Password, Factor::Otp]),
        ("urn:c:max", vec![Factor::Password, Factor::Fido]),
    ])
    .unwrap()
}

fn pending() -> Arc<dyn ConsumableStore<JourneyRecord>> {
    Arc::new(crate::auth::store::MemoryConsumableStore::new())
}

fn two_factor() -> MfaRequirement {
    MfaRequirement::Required(Policy::all([Factor::Password, Factor::Otp]).unwrap())
}

fn memory_states() -> Arc<dyn PasswordStateStore> {
    Arc::new(InMemoryPasswordStateStore::new())
}

fn five_minutes() -> Duration {
    Duration::seconds(300)
}

/// A fresh user table and a pipeline over it: the in-memory defaults, the
/// declared `acr` scale, and whatever the test swaps in through `edit`.
fn rig(
    edit: impl FnOnce(LoginPipelineBuilder) -> LoginPipelineBuilder,
) -> (LoginPipeline, Arc<Table>, Arc<dyn PasswordStateStore>) {
    let states = memory_states();
    let table = Table::new(Arc::clone(&states));
    let pipeline = edit(LoginPipeline::builder(table.clone()))
        .password_states(Arc::clone(&states))
        .acr_scale(scale())
        .build();
    (pipeline, table, states)
}

/// Another pipeline over the same table and state: a second replica.
fn replica(
    table: &Arc<Table>,
    states: &Arc<dyn PasswordStateStore>,
    edit: impl FnOnce(LoginPipelineBuilder) -> LoginPipelineBuilder,
) -> LoginPipeline {
    let table: Arc<Table> = Arc::clone(table);
    let credentials: Arc<dyn CredentialVerifier> = table;
    edit(LoginPipeline::builder(credentials))
        .password_states(Arc::clone(states))
        .acr_scale(scale())
        .build()
}

/// The variant name, so an assertion reads `left: "granted"` against
/// `right: "locked"` instead of a bare `assertion failed`.
fn shape(outcome: &LoginOutcome) -> &'static str {
    match outcome {
        LoginOutcome::Granted { .. } => "granted",
        LoginOutcome::NeedsFactor { .. } => "needs_factor",
        LoginOutcome::NeedsEnrollment { .. } => "needs_enrollment",
        LoginOutcome::PasswordChangeRequired { .. } => "password_change_required",
        LoginOutcome::Locked { .. } => "locked",
    }
}

async fn needs_token(outcome: LoginOutcome) -> String {
    let LoginOutcome::NeedsFactor { pending_token, .. } = outcome else {
        panic!("expected NeedsFactor, got {outcome:?}");
    };
    pending_token
}

// ------------------------------------------------------------------
// MFA policy wiring
// ------------------------------------------------------------------

/// Map §G, MFA policy wiring: an account with an enabled TOTP never gets
/// a grant from the password alone — the password step parks the login,
/// nothing is granted and no `Granted` is audited until the factor is
/// proven, and the spent token grants nothing on replay.
///
/// Negative controls (each must turn this red):
/// - resolving `Required(all([Password, Otp]))` as `all([Password])`, or
///   as `Off`: the password step would return `Granted` here;
/// - `enabled_factors` answering `[]` for an enrolled account: the step
///   would return `NeedsEnrollment`, not `NeedsFactor`.
#[tokio::test]
async fn a_second_factor_account_never_gets_a_token_from_password_alone() {
    let totp = Arc::new(Totp::default());
    let audit = Arc::new(MemoryLoginAuditSink::new());
    let (pipeline, table, _) = rig(|b| {
        b.mfa(two_factor(), totp.clone(), pending(), five_minutes())
            .audit(audit.clone())
    });
    table.add("alice", PASSWORD);
    totp.enroll("alice");

    let outcome = pipeline
        .password_login("alice", PASSWORD, Some("192.0.2.10"))
        .await
        .unwrap();
    assert_eq!(
        shape(&outcome),
        "needs_factor",
        "a second-factor account must not be granted from the password alone: {outcome:?}"
    );
    let token = needs_token(outcome.clone()).await;
    assert_eq!(
        outcome,
        LoginOutcome::NeedsFactor {
            pending_token: token.clone(),
            missing: vec![Factor::Otp],
        }
    );
    assert_eq!(totp.enabled_calls.load(Ordering::SeqCst), 1);
    let no_grant = |audit: &MemoryLoginAuditSink| {
        !audit
            .events()
            .iter()
            .any(|e| matches!(e, LoginEvent::Granted { .. }))
    };
    assert!(
        no_grant(&audit),
        "nothing granted yet: {:?}",
        audit.events()
    );

    // A wrong proof does not consume the login, and still grants nothing…
    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Otp, "000000", Some("192.0.2.10"))
            .await,
        LoginError::InvalidFactor
    ));
    assert!(no_grant(&audit));
    // …and the right one completes it, with the 2fa `acr`.
    assert_eq!(
        pipeline
            .complete_login(&token, &Presented::Otp, TOTP, Some("192.0.2.10"))
            .await
            .unwrap(),
        FactorOutcome::Granted {
            account: "alice".to_owned(),
            amr: vec!["pwd".to_owned(), "otp".to_owned()],
            acr: Some("urn:c:2fa".to_owned()),
        }
    );
    // The token is spent: a replay grants nothing.
    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Otp, TOTP, Some("192.0.2.10"))
            .await,
        LoginError::InvalidPending
    ));
    assert_eq!(
        audit
            .events()
            .iter()
            .filter(|e| matches!(e, LoginEvent::Granted { .. }))
            .count(),
        1,
        "exactly one grant, after the factor"
    );
}

/// The journey, not the host's verifier, keeps the password from counting
/// twice: even a source that vouches for anything cannot get a second
/// grant by presenting the password again.
#[tokio::test]
async fn the_journey_refuses_the_password_as_a_second_factor_however_the_host_vouches_for_it() {
    let (pipeline, table, _) = rig(|b| {
        b.mfa(
            two_factor(),
            Arc::new(Permissive),
            pending(),
            five_minutes(),
        )
    });
    table.add("alice", PASSWORD);
    let token = needs_token(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
    )
    .await;
    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Password, PASSWORD, None)
            .await,
        LoginError::InvalidFactor
    ));
}

/// A host that lists the password among its factors has a bug; the
/// pipeline must not let it turn a second-factor policy into a grant.
#[tokio::test]
async fn a_password_listed_as_a_second_factor_is_ignored() {
    struct PasswordListed;
    #[async_trait::async_trait]
    impl FactorSource for PasswordListed {
        async fn enabled_factors(&self, _account: &str) -> anyhow::Result<Vec<Factor>> {
            Ok(vec![Factor::Password, Factor::Otp])
        }
        async fn verify_factor(
            &self,
            _account: &str,
            _factor: &Presented,
            _proof: &str,
        ) -> anyhow::Result<bool> {
            Ok(true)
        }
    }
    let (pipeline, table, _) = rig(|b| {
        b.mfa(
            MfaRequirement::WhenEnrolled,
            Arc::new(PasswordListed),
            pending(),
            five_minutes(),
        )
    });
    table.add("alice", PASSWORD);
    let outcome = pipeline
        .password_login("alice", PASSWORD, None)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        LoginOutcome::NeedsFactor {
            pending_token: needs_token(outcome.clone()).await,
            missing: vec![Factor::Otp],
        },
        "the password never completes a second-factor policy"
    );
}

/// `WhenEnrolled`: an enrolled account needs a factor; an unenrolled one
/// signs in with the password alone, under a password-only journey.
#[tokio::test]
async fn when_enrolled_asks_only_an_enrolled_account_for_a_factor() {
    let totp = Arc::new(Totp::default());
    let (pipeline, table, _) = rig(|b| {
        b.mfa(
            MfaRequirement::WhenEnrolled,
            totp.clone(),
            pending(),
            five_minutes(),
        )
    });
    table.add("alice", PASSWORD);
    table.add("bob", PASSWORD);
    totp.enroll("alice");

    assert!(matches!(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::NeedsFactor { .. }
    ));
    assert_eq!(
        pipeline
            .password_login("bob", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::Granted {
            amr: vec!["pwd".to_owned()],
            acr: Some("urn:c:1fa".to_owned()),
        }
    );
}

/// `Required`: an account with no factor able to satisfy the policy is
/// told to enroll — never granted, never parked — and what it is told to
/// enroll in is exactly what the policy asks for and the account lacks.
///
/// Negative control: treating "cannot satisfy" as "password only" would
/// grant here.
#[tokio::test]
async fn a_required_policy_an_account_cannot_meet_asks_for_enrollment() {
    let totp = Arc::new(Totp::default());
    let parked = pending();
    let (pipeline, table, states) =
        rig(|b| b.mfa(two_factor(), totp.clone(), parked.clone(), five_minutes()));
    table.add("alice", PASSWORD);

    assert_eq!(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::NeedsEnrollment {
            missing: vec![Factor::Otp],
        }
    );
    assert_eq!(
        parked.claim("nothing", Utc::now()).await.unwrap(),
        Claim::Lost
    );

    // With otp enrolled the policy is satisfiable…
    totp.enroll("alice");
    assert!(matches!(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::NeedsFactor { .. }
    ));
    // …a stricter one names the factor still lacking…
    let strict = replica(&table, &states, |b| {
        b.mfa(
            MfaRequirement::Required(
                Policy::all([Factor::Password, Factor::Otp, Factor::Fido]).unwrap(),
            ),
            totp.clone(),
            pending(),
            five_minutes(),
        )
    });
    assert_eq!(
        strict
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::NeedsEnrollment {
            missing: vec![Factor::Fido],
        }
    );
    // …and an any-of policy is satisfiable by any one enrolled factor.
    let any = replica(&table, &states, |b| {
        b.mfa(
            MfaRequirement::Required(Policy::any([Factor::Otp, Factor::Fido]).unwrap()),
            totp.clone(),
            pending(),
            five_minutes(),
        )
    });
    let outcome = any.password_login("alice", PASSWORD, None).await.unwrap();
    assert_eq!(
        outcome,
        LoginOutcome::NeedsFactor {
            pending_token: needs_token(outcome.clone()).await,
            missing: vec![Factor::Otp, Factor::Fido],
        }
    );
}

// ------------------------------------------------------------------
// Password state wiring
// ------------------------------------------------------------------

/// Map §G, password expiry wiring: a password older than the maximum age
/// grants nothing but a change, at and past the boundary. And an account
/// with no recorded state is adopted as rotated-now by default, so a
/// deployment that turns expiry on does not lock out every legacy account.
///
/// Negative controls (each must turn this red):
/// - `max_age_days = None`: the stale account would be `Granted`;
/// - `age_days > max_age_days` instead of `>=`: the 90-day leg would be
///   `Granted`;
/// - `legacy_password_state` adopting as `initial(now)`: the no-record
///   account would be `PasswordChangeRequired`, not `Granted`.
#[tokio::test]
async fn an_expired_password_grants_nothing_but_a_change() {
    let audit = Arc::new(MemoryLoginAuditSink::new());
    let (pipeline, table, states) = rig(|b| {
        b.password_policy(PasswordPolicy::new(false, Some(90)))
            .audit(audit.clone())
    });
    table.add("stale", PASSWORD);
    table.add("legacy", PASSWORD);
    let now = Utc::now();
    states
        .put("stale", PasswordState::rotated(now - Duration::days(91)))
        .await
        .unwrap();

    let stale = pipeline
        .password_login("stale", PASSWORD, None)
        .await
        .unwrap();
    assert_eq!(
        stale,
        LoginOutcome::PasswordChangeRequired {
            reason: PasswordChangeReason::Expired {
                age_days: 91,
                max_age_days: 90,
            }
        }
    );
    // The boundary is inclusive: exactly 90 days is already stale…
    states
        .put("stale", PasswordState::rotated(now - Duration::days(90)))
        .await
        .unwrap();
    assert_eq!(
        pipeline
            .password_login("stale", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::PasswordChangeRequired {
            reason: PasswordChangeReason::Expired {
                age_days: 90,
                max_age_days: 90,
            }
        }
    );
    // …and one day short is fine.
    states
        .put("stale", PasswordState::rotated(now - Duration::days(89)))
        .await
        .unwrap();
    assert!(matches!(
        pipeline
            .password_login("stale", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::Granted { .. }
    ));

    // No recorded state: adopted as rotated at this login, and the
    // adoption written back so the next replica reads it.
    assert_eq!(
        pipeline
            .password_login("legacy", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::Granted {
            amr: vec!["pwd".to_owned()],
            acr: Some("urn:c:1fa".to_owned()),
        }
    );
    let adopted = states.get("legacy").await.unwrap().expect("adopted");
    assert!(!adopted.is_initial());
    assert_eq!(adopted.age_days(now), 0);
}

/// The adoption rule is the deployment's: adopting legacy accounts as
/// `initial` turns their first tracked login into a forced change — the
/// negative control of the test above, run for real — and nothing is
/// written back for an account that still has to change.
#[tokio::test]
async fn adopting_legacy_accounts_as_initial_forces_a_change() {
    let (pipeline, table, states) = rig(|b| {
        b.password_policy(PasswordPolicy::default())
            .legacy_password_state(|_account, now| PasswordState::initial(now))
    });
    table.add("legacy", PASSWORD);
    assert_eq!(
        pipeline
            .password_login("legacy", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::PasswordChangeRequired {
            reason: PasswordChangeReason::InitialPassword,
        }
    );
    assert_eq!(
        states.get("legacy").await.unwrap(),
        None,
        "a required change is not an adoption"
    );
    pipeline
        .change_password("legacy", PASSWORD, OTHER_PASSWORD, None)
        .await
        .unwrap();
    assert!(matches!(
        pipeline
            .password_login("legacy", OTHER_PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::Granted { .. }
    ));
}

/// A bootstrap password under the default rule: the first login may do
/// nothing but change it, and the change clears it.
#[tokio::test]
async fn an_initial_password_must_be_changed_and_a_change_clears_it() {
    let (pipeline, table, states) = rig(|b| b);
    table.add("alice", PASSWORD);
    states
        .put("alice", PasswordState::initial(Utc::now()))
        .await
        .unwrap();

    assert_eq!(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::PasswordChangeRequired {
            reason: PasswordChangeReason::InitialPassword,
        }
    );
    pipeline
        .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
        .await
        .unwrap();
    assert!(!states.get("alice").await.unwrap().unwrap().is_initial());
    assert!(matches!(
        pipeline
            .password_login("alice", OTHER_PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::Granted { .. }
    ));
}

// ------------------------------------------------------------------
// Lockout wiring
// ------------------------------------------------------------------

/// Map §G, persistent lockout: two pipelines over one `LockoutStore` are
/// two replicas. Five failures recorded by one are seen by the other on
/// the sixth attempt — even with the right password — and by a pipeline
/// rebuilt afterwards; and `Admin` cannot step around `admin`'s lock.
///
/// Negative controls (each must turn this red):
/// - each pipeline counting in its own process-local store: the sixth
///   attempt would be `Granted`;
/// - `clear` moved ahead of `verify_password`: every failure would reset
///   the bucket and the count would never reach five;
/// - a key that does not fold case: the `Admin` leg would be `Granted`.
#[tokio::test]
async fn a_lockout_outlives_the_process_and_counts_across_replicas() {
    let policy = LockoutPolicy::new(5, 300, 900);
    let shared: Arc<dyn LockoutStore> = Arc::new(InMemoryLockoutStore::new());
    let (_, table, states) = rig(|b| b.lockout(Arc::clone(&shared), policy));
    table.add("alice", PASSWORD);
    table.add("Admin", PASSWORD);

    // Replica A burns the budget; the failure that reaches the limit is
    // still a plain refusal.
    let a = replica(&table, &states, |b| b.lockout(Arc::clone(&shared), policy));
    for _ in 0..5 {
        assert!(refused_with!(
            a.password_login("alice", "wrong", None).await,
            LoginError::InvalidCredentials
        ));
    }

    // Replica B — a different pipeline over the same store — sees the lock
    // before it touches the credential, even for the right password.
    let b = replica(&table, &states, |b| b.lockout(Arc::clone(&shared), policy));
    let sixth = b.password_login("alice", PASSWORD, None).await.unwrap();
    assert_eq!(
        shape(&sixth),
        "locked",
        "the sixth attempt must be locked, got {sixth:?}"
    );

    // A pipeline rebuilt afterwards, same store: still locked.
    let c = replica(&table, &states, |b| b.lockout(Arc::clone(&shared), policy));
    let rebuilt = c.password_login("alice", PASSWORD, None).await.unwrap();
    assert_eq!(shape(&rebuilt), "locked", "a rebuilt pipeline, same store");

    // The key folds case: a lock on `admin` is a lock on `Admin`.
    for _ in 0..5 {
        let _ = c.password_login("admin", "wrong", None).await;
    }
    let other_case = c.password_login("Admin", PASSWORD, None).await.unwrap();
    assert_eq!(
        shape(&other_case),
        "locked",
        "Admin must not step around admin's lock"
    );

    // The contrast that is the defect: process-local stores do not travel.
    let local_a = replica(&table, &states, |b| {
        b.lockout(Arc::new(InMemoryLockoutStore::new()), policy)
    });
    let local_b = replica(&table, &states, |b| {
        b.lockout(Arc::new(InMemoryLockoutStore::new()), policy)
    });
    table.add("carol", PASSWORD);
    for _ in 0..5 {
        let _ = local_a.password_login("carol", "wrong", None).await;
    }
    let unshared = local_b
        .password_login("carol", PASSWORD, None)
        .await
        .unwrap();
    assert_eq!(shape(&unshared), "granted");
}

/// A wrong password and an unknown account are the same answer: one error,
/// one audit event, and one full hashing cost on each path.
///
/// Negative controls: a distinct verdict for unknown accounts, or skipping
/// the dummy verification (or verifying against a cheaper hash), turns the
/// probe or the error comparison red.
#[tokio::test]
async fn a_wrong_password_and_an_unknown_account_are_indistinguishable() {
    use crate::auth::passport::static_password::verify_probe;

    let audit = Arc::new(MemoryLoginAuditSink::new());
    let (pipeline, table, _) = rig(|b| b.audit(audit.clone()));
    table.add("alice", PASSWORD);

    let _ = verify_probe::take();
    let unknown = pipeline.password_login("nobody", PASSWORD, None).await;
    assert!(refused_with!(unknown, LoginError::InvalidCredentials));
    assert_eq!(
        verify_probe::take(),
        vec![DUMMY_HASH.to_owned()],
        "an unknown account pays exactly one full verification"
    );

    let _ = verify_probe::take();
    let wrong = pipeline.password_login("alice", "wrong", None).await;
    assert!(refused_with!(wrong, LoginError::InvalidCredentials));
    let checked = verify_probe::take();
    assert_eq!(checked.len(), 1, "exactly one verification");
    assert!(checked[0].starts_with("$argon2id$") && checked[0] != DUMMY_HASH);

    assert_eq!(
        unknown.unwrap_err().to_string(),
        wrong.unwrap_err().to_string()
    );
    let events = audit.events();
    let rejections = events
        .iter()
        .filter(|e| matches!(e, LoginEvent::PasswordRejected { .. }))
        .count();
    assert_eq!(rejections, 2, "one event shape for both");
}

/// The factor step is not a way around a lock, and factor guessing counts:
/// an attacker holding the password cannot buy unlimited TOTP guesses by
/// starting a fresh login each time.
#[tokio::test]
async fn factor_guesses_count_toward_the_lockout() {
    let totp = Arc::new(Totp::default());
    let (pipeline, table, _) =
        rig(|b| b.mfa(two_factor(), totp.clone(), pending(), five_minutes()));
    table.add("alice", PASSWORD);
    totp.enroll("alice");

    // One pending login, five wrong proofs: five failures against the
    // default budget of five.
    let token = needs_token(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
    )
    .await;
    for _ in 0..MAX_PENDING_ATTEMPTS {
        assert!(refused_with!(
            pipeline
                .complete_login(&token, &Presented::Otp, "000000", None)
                .await,
            LoginError::InvalidFactor
        ));
    }
    // The next password attempt — with the right password — is locked…
    assert!(matches!(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::Locked { .. }
    ));
    // …and so is the factor step: the voided token is simply unknown, and
    // a live one would meet the lock at its own step 3.
    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Otp, TOTP, None)
            .await,
        LoginError::InvalidPending
    ));
}

/// A client-scoped lockout (`hop|username`) counts each hop's attempts
/// separately, while the default scope does not.
#[tokio::test]
async fn a_scoped_lockout_counts_each_hop_on_its_own() {
    let policy = LockoutPolicy::new(1, 300, 900);
    let (scoped, table, _) = rig(|b| {
        b.lockout(Arc::new(InMemoryLockoutStore::new()), policy)
            .lockout_scope(LockoutScope::AccountAndHop)
    });
    table.add("alice", PASSWORD);
    let _ = scoped
        .password_login("alice", "wrong", Some("192.0.2.10"))
        .await;
    assert!(matches!(
        scoped
            .password_login("alice", PASSWORD, Some("192.0.2.20"))
            .await
            .unwrap(),
        LoginOutcome::Granted { .. }
    ));
    assert!(matches!(
        scoped
            .password_login("alice", PASSWORD, Some("192.0.2.10"))
            .await
            .unwrap(),
        LoginOutcome::Locked { .. }
    ));

    let (plain, table, _) = rig(|b| b.lockout(Arc::new(InMemoryLockoutStore::new()), policy));
    table.add("alice", PASSWORD);
    let _ = plain
        .password_login("alice", "wrong", Some("192.0.2.10"))
        .await;
    assert!(matches!(
        plain
            .password_login("alice", PASSWORD, Some("192.0.2.20"))
            .await
            .unwrap(),
        LoginOutcome::Locked { .. }
    ));
}

// ------------------------------------------------------------------
// Pending journey
// ------------------------------------------------------------------

/// A wrong proof does not consume the pending login, a step that still
/// needs more issues a new token and spends the old one, the journey then
/// completes with the `acr` its factors earn, and a token that was never
/// issued gets the same answer as a spent one.
#[tokio::test]
async fn a_pending_login_survives_a_wrong_proof_and_rotates_its_token_when_more_is_needed() {
    /// Two enrolled factors, each verified against its own proof.
    struct OtpAndFido;
    #[async_trait::async_trait]
    impl FactorSource for OtpAndFido {
        async fn enabled_factors(&self, _account: &str) -> anyhow::Result<Vec<Factor>> {
            Ok(vec![Factor::Otp, Factor::Fido])
        }
        async fn verify_factor(
            &self,
            _account: &str,
            factor: &Presented,
            proof: &str,
        ) -> anyhow::Result<bool> {
            Ok(match factor {
                Presented::Otp => proof == TOTP,
                Presented::Fido => proof == "assertion",
                _ => false,
            })
        }
    }
    let (pipeline, table, _) = rig(|b| {
        b.mfa(
            MfaRequirement::Required(
                Policy::all([Factor::Password, Factor::Otp, Factor::Fido]).unwrap(),
            ),
            Arc::new(OtpAndFido),
            pending(),
            five_minutes(),
        )
    });
    table.add("alice", PASSWORD);
    let token = needs_token(
        pipeline
            .password_login("alice", PASSWORD, Some("h"))
            .await
            .unwrap(),
    )
    .await;

    // Wrong proof: refused, and the token still works.
    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Otp, "wrong", Some("h"))
            .await,
        LoginError::InvalidFactor
    ));
    let step = pipeline
        .complete_login(&token, &Presented::Otp, TOTP, Some("h"))
        .await
        .unwrap();
    let FactorOutcome::NeedMore {
        account,
        pending_token: second,
        missing,
    } = step
    else {
        panic!("three factors were required: {step:?}");
    };
    assert_eq!(account, "alice");
    assert_eq!(missing, vec![Factor::Fido]);
    assert_ne!(second, token, "a new token is issued");
    assert_eq!(second.len(), 64, "256 bits of hex");

    // The old token is spent; the new one finishes the journey.
    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Otp, TOTP, Some("h"))
            .await,
        LoginError::InvalidPending
    ));
    assert_eq!(
        pipeline
            .complete_login(&second, &Presented::Fido, "assertion", Some("h"))
            .await
            .unwrap(),
        FactorOutcome::Granted {
            account: "alice".to_owned(),
            amr: vec!["pwd".to_owned(), "otp".to_owned(), "fido".to_owned()],
            acr: Some("urn:c:max".to_owned()),
        }
    );
    // A token that was never issued is unknown, same as a spent one.
    assert!(refused_with!(
        pipeline
            .complete_login("never-issued", &Presented::Otp, TOTP, Some("h"))
            .await,
        LoginError::InvalidPending
    ));
}

/// Five wrong proofs void the pending login; the sixth presentation of
/// the token, even with the right code, is refused as unknown.
#[tokio::test]
async fn a_pending_login_is_voided_after_five_wrong_proofs() {
    let totp = Arc::new(Totp::default());
    // A lockout budget wide enough that the void, not the lock, is what
    // this test measures.
    let (pipeline, table, _) = rig(|b| {
        b.lockout(
            Arc::new(InMemoryLockoutStore::new()),
            LockoutPolicy::new(50, 300, 900),
        )
        .mfa(two_factor(), totp.clone(), pending(), five_minutes())
    });
    table.add("alice", PASSWORD);
    totp.enroll("alice");
    let token = needs_token(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
    )
    .await;

    for _ in 0..MAX_PENDING_ATTEMPTS {
        assert!(refused_with!(
            pipeline
                .complete_login(&token, &Presented::Otp, "000000", None)
                .await,
            LoginError::InvalidFactor
        ));
    }
    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Otp, TOTP, None)
            .await,
        LoginError::InvalidPending
    ));
}

/// A pending token is bound to the client hop it was issued to, and a
/// presentation from another hop burns it.
#[tokio::test]
async fn a_pending_login_from_another_hop_is_refused_and_burned() {
    let totp = Arc::new(Totp::default());
    let (pipeline, table, _) =
        rig(|b| b.mfa(two_factor(), totp.clone(), pending(), five_minutes()));
    table.add("alice", PASSWORD);
    totp.enroll("alice");
    let token = needs_token(
        pipeline
            .password_login("alice", PASSWORD, Some("192.0.2.10"))
            .await
            .unwrap(),
    )
    .await;

    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Otp, TOTP, Some("192.0.2.20"))
            .await,
        LoginError::InvalidPending
    ));
    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Otp, TOTP, Some("192.0.2.10"))
            .await,
        LoginError::InvalidPending
    ));
}

/// The pipeline checks the record's expiry itself: through a store that
/// hands out an expired record (a buggy one, or one whose sweep has not
/// run), an old login still cannot be continued.
#[tokio::test]
async fn an_expired_pending_login_is_refused_even_through_a_lenient_store() {
    /// Claims with a clock a day behind, so an expired entry comes back.
    struct Lenient(Arc<dyn ConsumableStore<JourneyRecord>>);
    #[async_trait::async_trait]
    impl ConsumableStore<JourneyRecord> for Lenient {
        async fn put(
            &self,
            token: &str,
            payload: JourneyRecord,
            expires_at: DateTime<Utc>,
            now: DateTime<Utc>,
        ) -> anyhow::Result<()> {
            self.0.put(token, payload, expires_at, now).await
        }
        async fn claim(
            &self,
            token: &str,
            _now: DateTime<Utc>,
        ) -> anyhow::Result<Claim<JourneyRecord>> {
            self.0.claim(token, Utc::now() - Duration::days(1)).await
        }
        async fn sweep(&self, now: DateTime<Utc>) -> anyhow::Result<u64> {
            self.0.sweep(now).await
        }
    }
    let totp = Arc::new(Totp::default());
    let parked: Arc<dyn ConsumableStore<JourneyRecord>> = Arc::new(Lenient(pending()));
    let (pipeline, table, _) = rig(|b| {
        b.mfa(
            two_factor(),
            totp.clone(),
            Arc::clone(&parked),
            five_minutes(),
        )
    });
    table.add("alice", PASSWORD);
    totp.enroll("alice");

    // Two records whose expiry passed ten minutes ago. The lenient store
    // hands one out a day late (the probe proves it)…
    let then = Utc::now() - Duration::minutes(10);
    let expired = |account: &str| {
        JourneyRecord::new(
            account,
            &Policy::all([Factor::Password, Factor::Otp]).unwrap(),
            &["pwd".to_owned()],
            Some("h"),
            then - Duration::minutes(5),
            then,
        )
    };
    parked
        .put("probe", expired("alice"), then, then - Duration::minutes(5))
        .await
        .unwrap();
    assert!(
        matches!(
            parked.claim("probe", Utc::now()).await.unwrap(),
            Claim::Won(_)
        ),
        "sanity: the lenient store hands an expired record out"
    );
    // …and the pipeline's own expiry check refuses the other before any
    // proof is read.
    parked
        .put("stale", expired("alice"), then, then - Duration::minutes(5))
        .await
        .unwrap();
    assert!(refused_with!(
        pipeline
            .complete_login("stale", &Presented::Otp, TOTP, Some("h"))
            .await,
        LoginError::InvalidPending
    ));
    // A live token is unaffected.
    let token = needs_token(
        pipeline
            .password_login("alice", PASSWORD, Some("h"))
            .await
            .unwrap(),
    )
    .await;
    assert!(matches!(
        pipeline
            .complete_login(&token, &Presented::Otp, TOTP, Some("h"))
            .await
            .unwrap(),
        FactorOutcome::Granted { .. }
    ));
}

// ------------------------------------------------------------------
// Password change
// ------------------------------------------------------------------

/// A change writes the rotated state and the old password stops working
/// at once; a wrong current password changes nothing and counts as a
/// failure; a weak new password is refused before anything is written.
#[tokio::test]
async fn a_password_change_records_a_rotated_state_and_retires_the_old_password() {
    let audit = Arc::new(MemoryLoginAuditSink::new());
    let (pipeline, table, states) = rig(|b| b.audit(audit.clone()));
    table.add("alice", PASSWORD);
    states
        .put("alice", PasswordState::initial(Utc::now()))
        .await
        .unwrap();

    assert!(refused_with!(
        pipeline
            .change_password("alice", "wrong", OTHER_PASSWORD, None)
            .await,
        LoginError::InvalidCredentials
    ));
    assert!(refused_with!(
        pipeline.change_password("alice", PASSWORD, "short", None).await,
        LoginError::WeakPassword(message) if message.as_str() == "password must be at least 8 characters"
    ));
    assert!(
        states.get("alice").await.unwrap().unwrap().is_initial(),
        "nothing written yet"
    );

    pipeline
        .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
        .await
        .unwrap();
    assert!(!states.get("alice").await.unwrap().unwrap().is_initial());
    assert!(refused_with!(
        pipeline.password_login("alice", PASSWORD, None).await,
        LoginError::InvalidCredentials
    ));
    assert!(matches!(
        pipeline
            .password_login("alice", OTHER_PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::Granted { .. }
    ));
    assert!(audit
        .events()
        .iter()
        .any(|e| matches!(e, LoginEvent::PasswordChanged { .. })));
}

/// A locked account cannot change its password either: the change verifies
/// the current password, so it is gated by the same lock.
#[tokio::test]
async fn a_locked_account_cannot_change_its_password() {
    let (pipeline, table, _) = rig(|b| {
        b.lockout(
            Arc::new(InMemoryLockoutStore::new()),
            LockoutPolicy::new(1, 300, 900),
        )
    });
    table.add("alice", PASSWORD);
    let _ = pipeline
        .change_password("alice", "wrong", OTHER_PASSWORD, None)
        .await;
    assert!(matches!(
        pipeline
            .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
            .await,
        Err(LoginError::Locked { .. })
    ));
}

// ------------------------------------------------------------------
// Audit
// ------------------------------------------------------------------

/// No event the pipeline emits carries a password, a proof or a pending
/// token, in serialized form — so a sink may persist or log them raw.
///
/// Negative control: a `secret` / `proof` / `token` field on any event
/// this flow produces turns the `contains` assertions red.
#[tokio::test]
async fn no_event_ever_carries_a_secret() {
    let totp = Arc::new(Totp::default());
    let audit = Arc::new(MemoryLoginAuditSink::new());
    let (pipeline, table, _) = rig(|b| {
        b.mfa(two_factor(), totp.clone(), pending(), five_minutes())
            .audit(audit.clone())
    });
    table.add("alice", PASSWORD);
    totp.enroll("alice");

    // Rejected password, unknown account, parked login, rejected proof,
    // grant, hop mismatch, refused change, change: every event the flow emits.
    let _ = pipeline.password_login("alice", "hunter2", Some("h")).await;
    let _ = pipeline
        .password_login("nobody", "hunter2", Some("h"))
        .await;
    let token = needs_token(
        pipeline
            .password_login("alice", PASSWORD, Some("h"))
            .await
            .unwrap(),
    )
    .await;
    let _ = pipeline
        .complete_login(&token, &Presented::Otp, "111111", Some("h"))
        .await;
    let _ = pipeline
        .complete_login(&token, &Presented::Otp, TOTP, Some("h"))
        .await;
    let second = needs_token(
        pipeline
            .password_login("alice", PASSWORD, Some("h"))
            .await
            .unwrap(),
    )
    .await;
    let _ = pipeline
        .complete_login(&second, &Presented::Otp, TOTP, Some("elsewhere"))
        .await;
    let _ = pipeline
        .change_password("alice", "not-it", OTHER_PASSWORD, Some("h"))
        .await;
    pipeline
        .change_password("alice", PASSWORD, OTHER_PASSWORD, Some("h"))
        .await
        .unwrap();

    let events = audit.events();
    for kind in [
        "password_rejected",
        "factor_required",
        "factor_rejected",
        "granted",
        "pending_hop_mismatch",
        "password_change_rejected",
        "password_changed",
    ] {
        assert!(
            events.iter().any(|e| e.kind() == kind),
            "no {kind} event: {events:?}"
        );
    }
    let secrets = [
        PASSWORD,
        "hunter2",
        TOTP,
        "111111",
        "not-it",
        OTHER_PASSWORD,
        token.as_str(),
        second.as_str(),
    ];
    for event in &events {
        let json = serde_json::to_string(event).unwrap();
        for secret in secrets {
            assert!(!json.contains(secret), "{secret:?} leaked into {json}");
        }
    }
}

/// A failing sink never stops a sign-in.
#[tokio::test]
async fn a_failing_audit_sink_does_not_stop_a_login() {
    struct Broken;
    #[async_trait::async_trait]
    impl LoginAuditSink for Broken {
        async fn record(&self, _event: &LoginEvent) -> anyhow::Result<()> {
            anyhow::bail!("audit table unavailable")
        }
    }
    let (pipeline, table, _) = rig(|b| b.audit(Arc::new(Broken)));
    table.add("alice", PASSWORD);
    assert!(matches!(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::Granted { .. }
    ));
}

// ------------------------------------------------------------------
// Fail-closed ports
// ------------------------------------------------------------------

/// A port that fails refuses the sign-in: an unreachable lockout store is
/// not "no lockout", and an unreachable verifier is not "wrong password".
#[tokio::test]
async fn a_port_failure_refuses_the_sign_in() {
    struct Down;
    #[async_trait::async_trait]
    impl LockoutStore for Down {
        async fn status(&self, _key: &LockKey) -> anyhow::Result<LockStatus> {
            anyhow::bail!("lockout table unavailable")
        }
        async fn record_failure(
            &self,
            _key: &LockKey,
            _policy: &LockoutPolicy,
            _now: DateTime<Utc>,
        ) -> anyhow::Result<LockStatus> {
            anyhow::bail!("lockout table unavailable")
        }
        async fn clear(&self, _key: &LockKey) -> anyhow::Result<()> {
            anyhow::bail!("lockout table unavailable")
        }
    }
    struct NoVerifier;
    #[async_trait::async_trait]
    impl CredentialVerifier for NoVerifier {
        async fn verify_password(
            &self,
            _account: &str,
            _secret: &str,
        ) -> anyhow::Result<CredentialVerdict> {
            anyhow::bail!("user table unavailable")
        }
        async fn set_password(
            &self,
            _account: &str,
            _password_hash: &str,
            _state: &PasswordState,
        ) -> anyhow::Result<()> {
            anyhow::bail!("user table unavailable")
        }
    }
    let (locked_out, table, _) =
        rig(|b| b.lockout(Arc::new(Down), LockoutPolicy::new(5, 300, 900)));
    table.add("alice", PASSWORD);
    assert!(matches!(
        locked_out.password_login("alice", PASSWORD, None).await,
        Err(LoginError::Port(_))
    ));

    let unverifiable = LoginPipeline::builder(Arc::new(NoVerifier)).build();
    assert!(matches!(
        unverifiable.password_login("alice", PASSWORD, None).await,
        Err(LoginError::Port(_))
    ));
}
