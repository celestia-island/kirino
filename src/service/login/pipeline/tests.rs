//! The pipeline's end-to-end tests over in-memory ports.
//!
//! Every test builds its own ports (`rig`), so nothing here depends on order
//! or on another test's state; every "negative control" named in a doc
//! comment is a mutation that was applied to the pipeline and seen to turn
//! the named assertion red.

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

/// The grant constructors refuse an empty `amr`, so no path can hand a host a
/// session claim saying "nothing was proven".
///
/// This is the guard that makes "the pipeline always writes `amr`" a property
/// rather than an intention: every grant path in this module builds its
/// outcome through one of these two functions, so a future path that forgot to
/// fold a factor would fail here — loudly, as a port error — instead of
/// producing a session whose capability the security-label gate would have to
/// guess at.
///
/// A non-empty list passes through unchanged, so the guard cannot be confused
/// with a policy about *which* factor was proven.
///
/// MUT:grant-guard-removed (deleting either `is_empty` branch) turns the empty
/// legs from `Err` into `Ok` and reds them.
#[test]
fn a_grant_constructor_refuses_an_empty_amr() {
    assert!(matches!(
        granted(Vec::new(), None),
        Err(LoginError::Port(_))
    ));
    assert!(matches!(
        factor_granted("alice".to_owned(), Vec::new(), None),
        Err(LoginError::Port(_))
    ));

    // The non-empty legs pass through, unchanged, `acr` included.
    assert_eq!(
        granted(vec!["pwd".to_owned()], Some("urn:c:1fa".to_owned())).unwrap(),
        LoginOutcome::Granted {
            amr: vec!["pwd".to_owned()],
            acr: Some("urn:c:1fa".to_owned()),
        }
    );
    assert_eq!(
        factor_granted(
            "alice".to_owned(),
            vec!["pwd".to_owned(), "otp".to_owned()],
            None
        )
        .unwrap(),
        FactorOutcome::Granted {
            account: "alice".to_owned(),
            amr: vec!["pwd".to_owned(), "otp".to_owned()],
            acr: None,
        }
    );
}

/// A user table — account to Argon2id hash — that writes password state
/// through the same store the pipeline reads, the way a host would, and
/// counts how often its verifier is reached.
/// A hook fired at each credential verification with the 1-based attempt
/// number, so a test can sample the lockout bucket at that instant.
type VerifyHook = Arc<dyn Fn(usize) + Send + Sync>;

struct Table {
    hashes: Mutex<HashMap<String, String>>,
    states: Arc<dyn PasswordStateStore>,
    verify_calls: AtomicUsize,
    /// Fires at the moment a credential is verified, so a test can observe
    /// whether the attempt slot was already taken (count-before-verify) or
    /// not (verify-before-count).
    on_verify: Mutex<Option<VerifyHook>>,
}

impl Table {
    fn new(states: Arc<dyn PasswordStateStore>) -> Arc<Self> {
        Arc::new(Self {
            hashes: Mutex::new(HashMap::new()),
            states,
            verify_calls: AtomicUsize::new(0),
            on_verify: Mutex::new(None),
        })
    }

    fn add(&self, account: &str, password: &str) {
        self.hashes
            .lock()
            .unwrap()
            .insert(account.to_owned(), hash_password(password).unwrap());
    }

    fn verify_calls(&self) -> usize {
        self.verify_calls.load(Ordering::SeqCst)
    }

    /// The stored hash for `account`, so a test can say which password stands.
    fn stored_hash(&self, account: &str) -> Option<String> {
        self.hashes.lock().unwrap().get(account).cloned()
    }
}

#[async_trait::async_trait]
impl CredentialVerifier for Table {
    async fn verify_password(
        &self,
        account: &str,
        secret: &str,
    ) -> anyhow::Result<CredentialVerdict> {
        let nth = self.verify_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(hook) = self.on_verify.lock().unwrap().clone() {
            hook(nth);
        }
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
        // Honour the port's contract: the two writes never disagree, so a
        // failed state write puts the previous hash back (a real host does
        // both in one statement in its own database).
        let previous = self
            .hashes
            .lock()
            .unwrap()
            .insert(account.to_owned(), password_hash.to_owned());
        if let Err(e) = self.states.put(account, *state).await {
            match previous {
                Some(old) => {
                    self.hashes.lock().unwrap().insert(account.to_owned(), old);
                }
                None => {
                    self.hashes.lock().unwrap().remove(account);
                }
            }
            return Err(e);
        }
        Ok(())
    }
}

/// A verifier that holds every caller inside `verify_password` until the test
/// releases it: the window in which a "verify, then count" implementation lets
/// a whole burst through is held open on purpose, not hoped for.
struct Rendezvous {
    entered: AtomicUsize,
    release: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl CredentialVerifier for Rendezvous {
    async fn verify_password(
        &self,
        _account: &str,
        _secret: &str,
    ) -> anyhow::Result<CredentialVerdict> {
        self.entered.fetch_add(1, Ordering::SeqCst);
        self.release.notified().await;
        Ok(CredentialVerdict::WrongSecret)
    }

    async fn set_password(
        &self,
        _account: &str,
        _password_hash: &str,
        _state: &PasswordState,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not used")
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

/// A factor source with every factor enrolled that verifies every proof, so a
/// test can ask what the *journey* does with a factor the host would have
/// vouched for.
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

/// The change-password path charges its OWN budget (the `pwdchange`
/// namespace), BEFORE it reads the credential: a flood of wrong current
/// passwords locks the change for the account, the next attempt never reaches
/// the verifier, and the sign-in budget is untouched throughout.
///
/// Negative control (applied and seen red): read the block, verify, then
/// count - the sixth attempt still pays for a full verification.
#[tokio::test]
async fn a_change_password_flood_counts_before_it_verifies() {
    let policy = LockoutPolicy::new(5, 300, 900);
    let store = Arc::new(InMemoryLockoutStore::new());
    let (pipeline, table, states) =
        rig(|b| b.lockout(store.clone() as Arc<dyn LockoutStore>, policy));
    table.add("alice", PASSWORD);
    states
        .put("alice", PasswordState::rotated(Utc::now()))
        .await
        .unwrap();

    // Observe the account bucket at the instant the credential is verified:
    // the slot for THIS attempt must already be taken. An implementation that
    // verifies first and counts afterwards shows one fewer failure here. The
    // sample is the account key because this test passes no hop; a hop-scoped
    // run would need the scoped key instead.
    let observed: Arc<std::sync::Mutex<Vec<Option<u32>>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let store_hook = Arc::clone(&store);
        let seen = Arc::clone(&observed);
        let hook: VerifyHook = Arc::new(move |_nth: usize| {
            let sample = store_hook.peek_failures(&LockKey::scoped("pwdchange", "alice"));
            seen.lock().unwrap().push(sample);
        });
        *table.on_verify.lock().unwrap() = Some(hook);
    }

    // Only the change-password path makes these five failures. Each one is
    // counted BEFORE it verifies, so the bucket grows in step with the
    // verifier: an implementation that verifies first and counts afterwards
    // leaves the bucket one behind on the way in.
    for attempt in 1..=5u32 {
        let err = pipeline
            .change_password("alice", "wrong-current", OTHER_PASSWORD, None)
            .await
            .expect_err("a wrong current password is refused");
        assert!(
            matches!(err, LoginError::InvalidCredentials),
            "the refusal is the uniform one, got {err:?}"
        );
        assert_eq!(
            table.verify_calls(),
            attempt as usize,
            "attempt {attempt} verified once"
        );
        let samples = observed.lock().unwrap().clone();
        assert_eq!(
            samples.len(),
            attempt as usize,
            "attempt {attempt} was observed by the verifier hook"
        );
        assert_eq!(
            samples.last().copied().flatten(),
            Some(attempt),
            "attempt {attempt} must be counted BEFORE it verifies"
        );
        // The slot was taken before the credential was read: the bucket now
        // holds exactly this many failures.
        let stored = store
            .status(&LockKey::scoped("pwdchange", "alice"), Utc::now())
            .await
            .unwrap();
        // …and the SIGN-IN bucket is never touched by a change attempt: a
        // session holder failing to guess the old password must not lock the
        // owner out of signing in.
        let sign_in = store
            .status(&LockKey::account("alice"), Utc::now())
            .await
            .unwrap();
        assert!(
            matches!(sign_in, LockStatus::Clear),
            "a change attempt must never write into the sign-in bucket, got {sign_in:?}"
        );
        if attempt < 5 {
            assert!(
                matches!(stored, LockStatus::Clear),
                "attempt {attempt} is under the limit, got {stored:?}"
            );
        } else {
            assert!(
                matches!(stored, LockStatus::LockedUntil(_)),
                "the fifth attempt fills the bucket, got {stored:?}"
            );
        }
    }

    // The sixth is refused before any verification happens - and the sign-in
    // bucket is still clear, so the owner can still sign in with the right
    // password while the change endpoint is locked.
    let sign_in_after = store
        .status(&LockKey::account("alice"), Utc::now())
        .await
        .unwrap();
    assert!(
        matches!(sign_in_after, LockStatus::Clear),
        "five failed changes must leave the sign-in bucket untouched, got {sign_in_after:?}"
    );
    let verified_before = table.verify_calls();
    let sixth = pipeline
        .change_password("alice", "wrong-current", OTHER_PASSWORD, None)
        .await
        .expect_err("the change bucket is full");
    assert!(
        matches!(sixth, LoginError::Locked { .. }),
        "a filled bucket must lock, got {sixth:?}"
    );
    assert_eq!(
        table.verify_calls(),
        verified_before,
        "a locked change-password attempt must not reach the verifier"
    );
}

/// A parked change that completes clears the CHANGE budget, not the sign-in one.
///
/// An MFA account's change spends a change slot, parks for the factor, and
/// completes in `complete_login` - a different method from the direct change.
/// That fold used to release the SIGN-IN keys: it cleared a budget the journey
/// never spent and left the change budget it did spend to expire on its own,
/// so an account whose change budget had filled while parked could not change
/// its password until the TTL passed, even holding the right old password and
/// the factor. Completing the change must clear the change bucket and must not
/// touch the sign-in one.
///
/// Negative control (applied and seen red): release the sign-in keys at the
/// fold - `a parked change must NOT clear the sign-in budget` and the change
/// bucket stays at its spent count.
#[tokio::test]
async fn a_completed_parked_change_clears_the_change_budget_not_the_sign_in_one() {
    let policy = LockoutPolicy::new(5, 300, 900);
    let store = Arc::new(InMemoryLockoutStore::new());
    let totp = Arc::new(Totp::default());
    let (pipeline, table, states) = rig(|b| {
        b.lockout(store.clone() as Arc<dyn LockoutStore>, policy)
            .mfa(two_factor(), totp.clone(), pending(), five_minutes())
    });
    table.add("alice", PASSWORD);
    totp.enroll("alice");
    states
        .put("alice", PasswordState::rotated(Utc::now()))
        .await
        .unwrap();

    // The change parks on the right password (which releases its own slot),
    // and WHILE IT IS PARKED someone keeps guessing the old password: each
    // wrong attempt spends a change slot, exactly as it would for a session
    // holder trying to burn the budget.
    let parked = pipeline
        .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
        .await
        .unwrap();
    let token = change_token(parked).await;
    for _ in 0..2 {
        let _ = pipeline
            .change_password("alice", "wrong-current", OTHER_PASSWORD, None)
            .await;
    }
    let change_key = LockKey::scoped("pwdchange", "alice");
    assert_eq!(
        store.peek_failures(&change_key),
        Some(2),
        "two wrong current passwords spent two change slots while parked"
    );

    // Complete the change with the right factor: the fold must clear the
    // change budget those guesses spent.
    let done = pipeline
        .complete_login(&token, &Presented::Otp, TOTP, None)
        .await
        .unwrap();
    assert!(
        matches!(done, FactorOutcome::PasswordChanged { .. }),
        "the right proof writes the change: {done:?}"
    );
    assert_eq!(
        store.peek_failures(&change_key),
        None,
        "a completed change must clear the change budget"
    );
    // No sign-in was attempted in this scenario, so the sign-in bucket is
    // clear - and the fold must leave it that way rather than "releasing" it.
    assert!(matches!(
        store.status(&LockKey::account("alice"), Utc::now()).await,
        Ok(LockStatus::Clear)
    ));
    // …and the change budget is usable again at once.
    let again = pipeline
        .change_password("alice", OTHER_PASSWORD, PASSWORD, None)
        .await;
    assert!(
        matches!(again, Ok(PasswordChangeOutcome::NeedsFactor { .. })),
        "the change budget is free again right after the fold, got {again:?}"
    );
}

/// A wrong factor on a parked CHANGE spends the change budget, not the sign-in one.
///
/// `complete_login` continues the attempt that parked it, so a change journey
/// that is parked for a factor spends the CHANGE budget on its factor attempts.
/// It used to key the sign-in buckets here: a session holder with the old
/// password could then burn the sign-in budget through the factor step of a
/// change, and the owner would be locked out of signing in - the very lockout
/// the namespace split exists to remove, reached through the second door.
///
/// Negative control (applied and seen red): key `complete_login` by
/// `lock_keys` regardless of purpose - `a wrong factor on a parked change
/// must NOT write into the sign-in bucket`.
#[tokio::test]
async fn a_wrong_factor_on_a_parked_change_spends_the_change_budget() {
    let policy = LockoutPolicy::new(5, 300, 900);
    let store = Arc::new(InMemoryLockoutStore::new());
    let totp = Arc::new(Totp::default());
    let (pipeline, table, states) = rig(|b| {
        b.lockout(store.clone() as Arc<dyn LockoutStore>, policy)
            .mfa(two_factor(), totp.clone(), pending(), five_minutes())
    });
    table.add("alice", PASSWORD);
    totp.enroll("alice");
    states
        .put("alice", PasswordState::rotated(Utc::now()))
        .await
        .unwrap();

    let parked = pipeline
        .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
        .await
        .unwrap();
    let mut token = change_token(parked).await;

    // Two wrong proofs: each one continues the change journey and spends a
    // change slot.
    for i in 1..=2u32 {
        // `retry_token` panics unless the outcome is a Rejected with a fresh
        // token, which is the contract a wrong proof must keep.
        let (_, fresh) = retry_token(
            pipeline
                .complete_login(&token, &Presented::Otp, "000000", None)
                .await
                .unwrap(),
        );
        token = fresh;
        assert_eq!(
            store.peek_failures(&LockKey::scoped("pwdchange", "alice")),
            Some(i),
            "wrong factor {i} on a parked change must spend a change slot"
        );
        assert_eq!(
            store.peek_failures(&LockKey::account("alice")),
            None,
            "a wrong factor on a parked change must NOT write into the sign-in bucket"
        );
    }
}

/// A parked change is refused while the account's sign-in budget is locked.
///
/// Counting is apart - a wrong factor on a change spends a change slot - but
/// the check reads the sign-in lock too. Someone who got a change parked
/// before the account was locked (which takes the old password) must not finish
/// it with a stolen factor while the owner is locked out; the sign-in lock is
/// the account's last door, and
/// the sign-in side already refuses a parked factor step under it.
///
/// Negative control (applied and seen red): drop the sign-in read for a change
/// journey - `a parked change must be refused while the sign-in budget is
/// locked`, the fold goes through instead.
#[tokio::test]
async fn a_parked_change_is_refused_while_the_sign_in_budget_is_locked() {
    let policy = LockoutPolicy::new(5, 300, 900);
    let store = Arc::new(InMemoryLockoutStore::new());
    let totp = Arc::new(Totp::default());
    let (pipeline, table, states) = rig(|b| {
        b.lockout(store.clone() as Arc<dyn LockoutStore>, policy)
            .mfa(two_factor(), totp.clone(), pending(), five_minutes())
    });
    table.add("alice", PASSWORD);
    totp.enroll("alice");
    states
        .put("alice", PasswordState::rotated(Utc::now()))
        .await
        .unwrap();

    // The change parks while the account can still sign in.
    let parked = pipeline
        .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
        .await
        .unwrap();
    let token = change_token(parked).await;

    // Then the sign-in budget fills: five wrong passwords.
    for _ in 0..5 {
        let _ = pipeline.password_login("alice", "wrong", None).await;
    }
    assert!(matches!(
        store.status(&LockKey::account("alice"), Utc::now()).await,
        Ok(LockStatus::LockedUntil(_))
    ));

    // The RIGHT factor must not finish the parked change now.
    let refused = pipeline
        .complete_login(&token, &Presented::Otp, TOTP, None)
        .await;
    assert!(
        matches!(refused, Err(LoginError::Locked { .. })),
        "a parked change must be refused while the sign-in budget is locked, got {refused:?}"
    );
    // …and nothing was written: the stored hash is still the OLD password's.
    // (The lock answers every sign-in right now, so the credential table is
    // the only witness that can tell the two passwords apart.)
    let stored = table
        .stored_hash("alice")
        .expect("the account still has a stored hash");
    // Argon2 salts each hash, so the two passwords are told apart by
    // verification, never by string equality.
    assert!(
        verify_password(PASSWORD, &stored).unwrap(),
        "the refused fold must leave the OLD password in place"
    );
    assert!(
        !verify_password(OTHER_PASSWORD, &stored).unwrap(),
        "the refused fold must not have written the new password"
    );
}

/// A spent CHANGE budget never stops a sign-in.
///
/// The other half of the split: the sign-in journey reads only the sign-in
/// buckets, so an account whose change budget is full - someone who knows the
/// current password and keeps getting the new one wrong - can still sign in.
/// Together with the locked-account test above this pins both directions of
/// the asymmetry: neither budget ever answers for the other.
///
/// Negative control (applied and seen red): make the sign-in journey read the
/// change budget - `a full change budget must not stop the sign-in`.
#[tokio::test]
async fn a_spent_change_budget_leaves_the_sign_in_alone() {
    let policy = LockoutPolicy::new(5, 300, 900);
    let store = Arc::new(InMemoryLockoutStore::new());
    let (pipeline, table, states) =
        rig(|b| b.lockout(store.clone() as Arc<dyn LockoutStore>, policy));
    table.add("alice", PASSWORD);
    states
        .put("alice", PasswordState::rotated(Utc::now()))
        .await
        .unwrap();

    // Fill the change budget with wrong current passwords.
    for _ in 0..5 {
        let _ = pipeline
            .change_password("alice", "wrong-current", OTHER_PASSWORD, None)
            .await;
    }
    assert!(matches!(
        store
            .status(&LockKey::scoped("pwdchange", "alice"), Utc::now())
            .await,
        Ok(LockStatus::LockedUntil(_))
    ));
    assert!(
        matches!(
            pipeline
                .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
                .await,
            Err(LoginError::Locked { .. })
        ),
        "the change endpoint is locked for this account"
    );

    // The sign-in budget is a different one: the correct password still
    // signs in, and this account has no factor so the grant is outright.
    let signed_in = pipeline.password_login("alice", PASSWORD, None).await;
    assert!(
        matches!(signed_in, Ok(LoginOutcome::Granted { .. })),
        "a spent change budget must not stop the sign-in, got {signed_in:?}"
    );
}

/// The hash write and the state write never disagree: when the state write
/// fails, the previous hash is put back, so the old password still works and
/// the new one never does.
///
/// Negative control (applied and seen red): drop the compensating write - the
/// old password stops working, reding on `the previous hash must be restored`.
/// (The leg further down that shows the rejected new password does not work
/// is the secondary half: the first one fires whether or not that is reached.)
#[tokio::test]
async fn a_failed_state_write_restores_the_previous_password() {
    let states = Arc::new(FailingPut::new());
    let table = Table::new(Arc::clone(&states) as Arc<dyn PasswordStateStore>);
    let pipeline = LoginPipeline::builder(table.clone() as Arc<dyn CredentialVerifier>)
        .password_states(Arc::clone(&states) as Arc<dyn PasswordStateStore>)
        .acr_scale(scale())
        .build();
    table.add("alice", PASSWORD);
    states
        .put("alice", PasswordState::initial(Utc::now()))
        .await
        .unwrap();

    states.start_failing();
    let err = pipeline
        .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
        .await
        .expect_err("the state write fails");
    assert!(
        format!("{err:?}").contains("state store down"),
        "the failure names the store, got {err:?}"
    );

    states.stop_failing();
    // The old password is untouched...
    let old = pipeline.password_login("alice", PASSWORD, None).await;
    assert!(
        !matches!(old, Err(LoginError::InvalidCredentials)),
        "the previous hash must be restored, got {old:?}"
    );
    // ...and the new one was never installed.
    let fresh = pipeline.password_login("alice", OTHER_PASSWORD, None).await;
    assert!(
        matches!(fresh, Err(LoginError::InvalidCredentials)),
        "the rejected new password must not work, got {fresh:?}"
    );
}

/// A state store whose `put` can be told to fail, so the compensating write
/// in `set_password` is observable: the hash must go back to the old value.
struct FailingPut {
    inner: InMemoryPasswordStateStore,
    fail: std::sync::atomic::AtomicBool,
}

impl FailingPut {
    fn new() -> Self {
        Self {
            inner: InMemoryPasswordStateStore::new(),
            fail: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn stop_failing(&self) {
        self.fail.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    fn start_failing(&self) {
        self.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl PasswordStateStore for FailingPut {
    async fn get(&self, account: &str) -> anyhow::Result<Option<PasswordState>> {
        self.inner.get(account).await
    }

    async fn put(&self, account: &str, state: PasswordState) -> anyhow::Result<()> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(anyhow::anyhow!("state store down"));
        }
        self.inner.put(account, state).await
    }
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
    let pipeline = edit(LoginPipeline::builder(
        table.clone() as Arc<dyn CredentialVerifier>
    ))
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
    let credentials: Arc<dyn CredentialVerifier> = table.clone();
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

fn change_shape(outcome: &PasswordChangeOutcome) -> &'static str {
    match outcome {
        PasswordChangeOutcome::Changed => "changed",
        PasswordChangeOutcome::NeedsFactor { .. } => "needs_factor",
        PasswordChangeOutcome::NeedsEnrollment { .. } => "needs_enrollment",
    }
}

async fn needs_token(outcome: LoginOutcome) -> String {
    let LoginOutcome::NeedsFactor { pending_token, .. } = outcome else {
        panic!("expected NeedsFactor, got {outcome:?}");
    };
    pending_token
}

async fn change_token(outcome: PasswordChangeOutcome) -> String {
    let PasswordChangeOutcome::NeedsFactor { pending_token, .. } = outcome else {
        panic!("expected NeedsFactor, got {outcome:?}");
    };
    pending_token
}

/// The fresh token a refused proof came back with.
fn retry_token(outcome: FactorOutcome) -> (u32, String) {
    let FactorOutcome::Rejected {
        attempts_left,
        pending_token: Some(token),
    } = outcome
    else {
        panic!("expected Rejected with a fresh token, got {outcome:?}");
    };
    (attempts_left, token)
}

// ------------------------------------------------------------------
// MFA policy wiring
// ------------------------------------------------------------------

/// Map §G, MFA policy wiring: an account with an enabled TOTP never gets a
/// grant from the password alone — the password step parks the journey,
/// nothing is granted and no `Granted` is audited until the factor is proven,
/// and a spent token grants nothing on replay.
///
/// Negative controls (each was applied and seen red):
/// - resolving `Required(all([Password, Otp]))` as `all([Password])`:
///   `left: "granted"` / `right: "needs_factor"` at the first assertion;
/// - `enabled_factors` answering `[]` for an enrolled account: the step
///   returns `NeedsEnrollment`, not `NeedsFactor`.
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

    // A wrong proof is refused with a fresh token, and still grants nothing…
    let (left, fresh) = retry_token(
        pipeline
            .complete_login(&token, &Presented::Otp, "000000", Some("192.0.2.10"))
            .await
            .unwrap(),
    );
    assert_eq!(left, MAX_PENDING_ATTEMPTS - 1);
    assert_ne!(fresh, token, "the refused token is spent");
    assert!(no_grant(&audit));
    // …the old token is dead…
    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Otp, TOTP, Some("192.0.2.10"))
            .await,
        LoginError::InvalidPending
    ));
    // …and the right one on the fresh token completes it, with the 2fa `acr`.
    assert_eq!(
        pipeline
            .complete_login(&fresh, &Presented::Otp, TOTP, Some("192.0.2.10"))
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
            .complete_login(&fresh, &Presented::Otp, TOTP, Some("192.0.2.10"))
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
/// twice: even a source that vouches for anything cannot get a second grant by
/// presenting the password again.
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

/// A host that lists the password among its factors has a bug; the pipeline
/// must not let it turn a second-factor policy into a grant.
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

/// `Required`: an account with no factor able to satisfy the policy is told
/// to enroll — never granted, never parked — and what it is told to enroll in
/// is exactly what the policy asks for and the account lacks.
///
/// Negative controls (each was applied and seen red): treating "cannot
/// satisfy" as "password only" grants at the first assertion.
#[tokio::test]
async fn a_required_policy_an_account_cannot_meet_asks_for_enrollment() {
    let totp = Arc::new(Totp::default());
    let parked = Arc::new(crate::auth::store::MemoryConsumableStore::<JourneyRecord>::new());
    let (pipeline, table, states) = rig(|b| {
        b.mfa(
            two_factor(),
            totp.clone(),
            parked.clone() as Arc<dyn ConsumableStore<JourneyRecord>>,
            five_minutes(),
        )
    });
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
    // The store is enumerable, and the enrollment-required path parked nothing
    // in it: no token exists that would continue this account's journey. (A
    // claim of a token that was never parked proves nothing on its own, so
    // the positive half below shows a claim succeeding on a real record.)
    assert!(parked.is_empty().await, "nothing was parked");
    // Positive half: a real record under a known token claims as `Won`.
    let now = Utc::now();
    parked
        .put(
            "parked-for-the-claim",
            JourneyRecord::new(
                "alice",
                JourneyPurpose::Login,
                &Policy::all([Factor::Password, Factor::Otp]).unwrap(),
                &["pwd".to_owned()],
                None,
                now,
                now + Duration::seconds(60),
            ),
            now + Duration::seconds(60),
            now,
        )
        .await
        .unwrap();
    assert!(matches!(
        parked.claim("parked-for-the-claim", now).await.unwrap(),
        Claim::Won(_)
    ));
    assert!(parked.is_empty().await);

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
/// grants nothing but a change, at and past the boundary. An account with no
/// recorded state is adopted as rotated-now by default (and that adoption is
/// audited, so the guessed age is on the record), so a deployment that turns
/// expiry on does not lock out every legacy account.
///
/// Negative controls (each was applied and seen red):
/// - `max_age_days = None`: the stale account is `Granted`;
/// - `age_days > max_age_days` instead of `>=`: the 90-day leg is `Granted`,
///   `left: Granted { .. }` / `right: PasswordChangeRequired { Expired { 90, 90 } }`;
/// - `legacy_password_state` adopting as `initial(now)`: the no-record
///   account is `PasswordChangeRequired`, not `Granted`;
/// - dropping the `LegacyPasswordAdopted` event: the audit assertion below.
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

    // No recorded state: adopted as rotated at this login, written back so the
    // next replica reads it, and put on the audit trail.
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
    let events = audit.events();
    let adopted_accounts: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            LoginEvent::LegacyPasswordAdopted { account } => Some(account.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        adopted_accounts,
        vec!["legacy"],
        "the guessed age is recorded for exactly the adopted account"
    );
}

/// The adoption rule is the deployment's: the strict mode adopts legacy
/// accounts as `initial` and turns their first tracked login into a forced
/// change — the negative control of the test above, run for real — and
/// nothing is written back for an account that still has to change.
#[tokio::test]
async fn adopting_legacy_accounts_as_initial_forces_a_change() {
    let audit = Arc::new(MemoryLoginAuditSink::new());
    let (pipeline, table, states) = rig(|b| {
        b.password_policy(PasswordPolicy::default())
            .legacy_password_state(|_account, now| PasswordState::initial(now))
            .audit(audit.clone())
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
    assert!(!audit
        .events()
        .iter()
        .any(|e| matches!(e, LoginEvent::LegacyPasswordAdopted { .. })));
    pipeline
        .change_password("legacy", PASSWORD, OTHER_PASSWORD, None)
        .await
        .unwrap();
    assert!(
        matches!(
            pipeline
                .change_password("legacy", PASSWORD, OTHER_PASSWORD, None)
                .await,
            Err(LoginError::InvalidCredentials)
        ),
        "the old password is dead"
    );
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
    assert_eq!(
        pipeline
            .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
            .await
            .unwrap(),
        PasswordChangeOutcome::Changed
    );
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

/// Map §G, persistent lockout: two pipelines over one `LockoutStore` are two
/// replicas. Five failures recorded by one are seen by the other on the sixth
/// attempt — even with the right password — and by a pipeline rebuilt
/// afterwards; and `Admin` cannot step around `admin`'s lock.
///
/// Negative controls (each was applied and seen red):
/// - each pipeline counting in its own process-local store: the sixth attempt
///   is `Granted` (the contrast leg at the end is that defect, run for real);
/// - the slot taken after `verify_password` instead of before: the sixth
///   attempt is still refused, so this test survives it — the pin that
///   catches it is `a_locked_account_never_reaches_the_credential_verifier`;
/// - a key that does not fold case: `left: "granted"` / `right: "locked"` at
///   the `Admin` assertion.
#[tokio::test]
async fn a_lockout_outlives_the_process_and_counts_across_replicas() {
    let policy = LockoutPolicy::new(5, 300, 900);
    let shared: Arc<dyn LockoutStore> = Arc::new(InMemoryLockoutStore::new());
    let (_, table, states) = rig(|b| b.lockout(Arc::clone(&shared), policy));
    table.add("alice", PASSWORD);
    table.add("Admin", PASSWORD);

    // Replica A burns the budget; the attempt that reaches it is still a
    // plain refusal.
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

/// "Locked means no credential work" is pinned directly: once the budget is
/// spent, a further `password_login` is `Locked` and the credential verifier
/// is not called at all.
///
/// Negative control (applied and seen red): the attempt slot taken after
/// `verify_password` instead of before — `left: 6` / `right: 5`.
#[tokio::test]
async fn a_locked_account_never_reaches_the_credential_verifier() {
    let (pipeline, table, _) = rig(|b| b);
    table.add("alice", PASSWORD);
    for _ in 0..5 {
        let _ = pipeline.password_login("alice", "wrong", None).await;
    }
    assert_eq!(table.verify_calls(), 5, "the budget's worth of attempts");
    let again = pipeline
        .password_login("alice", PASSWORD, None)
        .await
        .unwrap();
    assert_eq!(shape(&again), "locked");
    assert_eq!(
        table.verify_calls(),
        5,
        "a locked account's credential is never read or hashed"
    );
    // The change path is NOT gated by the sign-in lock: it spends its own
    // budget under the `pwdchange` namespace. A sign-in lock therefore leaves
    // the change endpoint its full budget — the two answer different
    // questions (see `change_lock_keys`). Before the namespaces were split,
    // this call answered `Locked`, and someone holding a session and the
    // current password could lock the owner out of signing in by failing
    // changes.
    let changed = pipeline
        .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
        .await;
    assert!(
        matches!(changed, Ok(PasswordChangeOutcome::Changed)),
        "the change budget is separate from the sign-in lock, got {changed:?}"
    );
    assert_eq!(table.verify_calls(), 6, "the change verified once");
}

/// The attempt slot is atomic, so a burst cannot slip past a budget: of
/// twenty concurrent wrong passwords against a budget of five, exactly five
/// reach the verifier — the other fifteen are refused without any credential
/// work. The verifier holds each caller until the test releases it, so the
/// window a "verify, then count" implementation leaves open is held wide.
///
/// Negative control (applied and seen red): `reserve` replaced by "verify,
/// then record" — `left: 20` / `right: 5`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_concurrent_wrong_passwords_put_exactly_five_into_the_verifier() {
    let rendezvous = Arc::new(Rendezvous {
        entered: AtomicUsize::new(0),
        release: tokio::sync::Notify::new(),
    });
    let pipeline = LoginPipeline::builder(rendezvous.clone() as Arc<dyn CredentialVerifier>)
        .lockout(
            Arc::new(InMemoryLockoutStore::new()),
            LockoutPolicy::new(5, 300, 900),
        )
        .build();
    let mut handles = Vec::new();
    for _ in 0..20 {
        let pipeline = pipeline.clone();
        handles.push(tokio::spawn(async move {
            pipeline.password_login("alice", "wrong", None).await
        }));
    }
    // Let every attempt take its slot (or be refused) before any verifier
    // returns, so the count below is the whole burst's.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    rendezvous.release.notify_waiters();

    let mut locked = 0;
    let mut refused = 0;
    for handle in handles {
        match tokio::time::timeout(std::time::Duration::from_secs(10), handle)
            .await
            .expect("no attempt may hang")
            .unwrap()
        {
            Ok(outcome) => {
                assert_eq!(shape(&outcome), "locked");
                locked += 1;
            }
            Err(LoginError::InvalidCredentials) => refused += 1,
            other => panic!("unexpected: {other:?}"),
        }
    }
    assert_eq!(
        rendezvous.entered.load(Ordering::SeqCst),
        5,
        "exactly the budget"
    );
    assert_eq!(refused, 5);
    assert_eq!(locked, 15);
}

/// The attempt slot is taken for an unknown account too, so a lock is not an
/// account-existence oracle: after the budget is spent on a name that does
/// not exist, the next attempt gets the same `Locked` a real account would.
#[tokio::test]
async fn an_unknown_account_is_locked_exactly_like_a_real_one() {
    let (pipeline, table, _) = rig(|b| b);
    table.add("real", PASSWORD);
    for _ in 0..5 {
        let _ = pipeline.password_login("ghost", "wrong", None).await;
    }
    let ghost = pipeline
        .password_login("ghost", PASSWORD, None)
        .await
        .unwrap();
    let real = pipeline
        .password_login("real", PASSWORD, None)
        .await
        .unwrap();
    assert_eq!(shape(&ghost), "locked", "an unknown account locks too");
    assert_eq!(shape(&real), "granted", "and only its own bucket");
    // A real account's lock reads the same.
    for _ in 0..5 {
        let _ = pipeline.password_login("real", "wrong", None).await;
    }
    let real = pipeline
        .password_login("real", PASSWORD, None)
        .await
        .unwrap();
    match (ghost, real) {
        (LoginOutcome::Locked { .. }, LoginOutcome::Locked { .. }) => {}
        _ => panic!("both must be Locked"),
    }
}

/// A wrong password and an unknown account are the same answer: one error,
/// one audit event, and one full hashing cost on each path.
///
/// Negative controls (applied and seen red): a distinct verdict for unknown
/// accounts; skipping the dummy verification (`left: []` against the dummy
/// hash).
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

    // One pending login, five wrong proofs (each on the fresh token the
    // refusal issued): five failures against the default budget of five.
    let mut token = needs_token(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
    )
    .await;
    for _ in 0..MAX_PENDING_ATTEMPTS {
        let outcome = pipeline
            .complete_login(&token, &Presented::Otp, "000000", None)
            .await
            .unwrap();
        let FactorOutcome::Rejected {
            attempts_left,
            pending_token,
        } = outcome
        else {
            panic!("a wrong proof is Rejected: {outcome:?}");
        };
        if let Some(fresh) = pending_token {
            assert!(attempts_left > 0);
            token = fresh;
        } else {
            assert_eq!(attempts_left, 0, "the last wrong proof voids the journey");
        }
    }
    // The next password attempt — with the right password — is locked…
    assert!(matches!(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::Locked { .. }
    ));
    // …and the voided token is simply unknown.
    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Otp, TOTP, None)
            .await,
        LoginError::InvalidPending
    ));
}

/// A hop lock is the hop's own: give the hop bucket a tighter budget than
/// the account and the two become distinguishable. Five attempts from one hop
/// fill only the hop's budget, so that hop is refused while a different hop
/// is still granted - which is exactly what "reserve only the account bucket"
/// would get wrong in the other direction, and what a shared bucket cannot
/// show.
///
/// Implemented with a decorator rather than a second policy field: the store
/// below charges a tighter budget under hop keys, which is a property only of
/// the test.
///
/// Negative control (applied and seen red): charge the hop key with the
/// account policy - the "another hop is granted" leg still holds, but the
/// "this hop is refused" leg reds (`left: "granted" / right: "locked"`).
#[tokio::test]
async fn a_hop_lock_is_its_own() {
    let account_policy = LockoutPolicy::new(50, 300, 900);
    let hop_policy = LockoutPolicy::new(5, 300, 900);
    let inner = Arc::new(InMemoryLockoutStore::new());
    let store = Arc::new(TighterHopStore {
        inner: Arc::clone(&inner),
        hop_policy,
        account_policy,
    });
    let (scoped, table, _) = rig(|b| {
        b.lockout(store.clone() as Arc<dyn LockoutStore>, account_policy)
            .lockout_scope(LockoutScope::AccountAndHop)
    });
    table.add("alice", PASSWORD);

    for _ in 0..5 {
        assert!(scoped
            .password_login("alice", "wrong", Some("192.0.2.60"))
            .await
            .is_err());
    }
    let from_locked_hop = scoped
        .password_login("alice", PASSWORD, Some("192.0.2.60"))
        .await
        .unwrap();
    assert_eq!(
        shape(&from_locked_hop),
        "locked",
        "the tighter hop budget is spent"
    );
    let from_other_hop = scoped
        .password_login("alice", PASSWORD, Some("192.0.2.61"))
        .await
        .unwrap();
    assert_eq!(
        shape(&from_other_hop),
        "granted",
        "the account still has room, so another hop is served"
    );
}

/// Charges hop-scoped keys with the tighter policy and account keys with the
/// wide one, so a test can tell the two buckets apart.
struct TighterHopStore {
    inner: Arc<InMemoryLockoutStore>,
    hop_policy: LockoutPolicy,
    account_policy: LockoutPolicy,
}

#[async_trait::async_trait]
impl LockoutStore for TighterHopStore {
    async fn status(&self, key: &LockKey, now: DateTime<Utc>) -> anyhow::Result<LockStatus> {
        self.inner.status(key, now).await
    }

    async fn reserve(
        &self,
        key: &LockKey,
        _policy: &LockoutPolicy,
        now: DateTime<Utc>,
    ) -> anyhow::Result<LockStatus> {
        let policy = if key.as_str().contains('|') {
            &self.hop_policy
        } else {
            &self.account_policy
        };
        self.inner.reserve(key, policy, now).await
    }

    async fn record_failure(
        &self,
        key: &LockKey,
        _policy: &LockoutPolicy,
        now: DateTime<Utc>,
    ) -> anyhow::Result<LockStatus> {
        let policy = if key.as_str().contains('|') {
            &self.hop_policy
        } else {
            &self.account_policy
        };
        self.inner.record_failure(key, policy, now).await
    }

    async fn clear(&self, key: &LockKey) -> anyhow::Result<()> {
        self.inner.clear(key).await
    }
}

/// A hop bucket is charged by the real sign-in path, not only by a test that
/// reserves it by hand: a flood from one hop fills that hop's bucket, and the
/// bucket is observably blocked.
///
/// Note the shape: both buckets share one [`LockoutPolicy`], so the same
/// flood also fills the account bucket. That is why this test observes the
/// hop bucket directly instead of inferring it from a login outcome - under
/// "reserve only the account bucket" the outcome legs stay green and only the
/// probe below is left to catch it.
///
/// Contrast [`a_hop_lock_is_its_own`], which gives the hop bucket a tighter
/// policy so the two buckets cannot be confused.
///
/// Negative control (applied and seen red): reserve only the account bucket -
/// this test reds on `the flooded hop's own bucket must hold the block`.
#[tokio::test]
async fn a_flooded_hop_fills_its_own_bucket() {
    let policy = LockoutPolicy::new(5, 300, 900);
    let store = Arc::new(InMemoryLockoutStore::new());
    let (scoped, table, _) = rig(|b| {
        b.lockout(store.clone() as Arc<dyn LockoutStore>, policy)
            .lockout_scope(LockoutScope::AccountAndHop)
    });
    table.add("alice", PASSWORD);

    // Fill one hop's bucket through the real path.
    for _ in 0..5 {
        let err = scoped
            .password_login("alice", "wrong", Some("192.0.2.50"))
            .await
            .expect_err("a wrong password is refused");
        assert!(
            matches!(err, LoginError::InvalidCredentials),
            "the refusal is the uniform one, got {err:?}"
        );
    }
    // The hop bucket is full; the account bucket is not.
    assert!(
        matches!(
            store
                .status(&LockKey::scoped("192.0.2.50", "alice"), Utc::now())
                .await
                .unwrap(),
            LockStatus::LockedUntil(_)
        ),
        "the flooded hop's own bucket must hold the block"
    );

    // A sixth attempt from that hop is refused WITHOUT a credential read.
    let verified_before = table.verify_calls();
    let refused = scoped
        .password_login("alice", PASSWORD, Some("192.0.2.50"))
        .await
        .unwrap();
    assert_eq!(shape(&refused), "locked", "the flooded hop is refused");
    assert_eq!(
        table.verify_calls(),
        verified_before,
        "a locked hop must not reach the credential verifier"
    );

    // The account bucket was charged by the same flood, so a different hop
    // is refused too - reserving charges every bucket, and that is what
    // keeps a rotating hop string from minting a fresh budget.
    let other = scoped
        .password_login("alice", PASSWORD, Some("192.0.2.51"))
        .await
        .unwrap();
    assert_eq!(
        shape(&other),
        "locked",
        "the flood also filled the account bucket"
    );
}

/// A client-scoped lockout never widens the account's budget: the account's
/// bucket is always counted, so five failures from one hop lock every hop,
/// and the hop bucket on its own refuses that hop while the account's stays
/// clear.
///
/// Negative control (applied and seen red): only the account bucket reserved,
/// the hop bucket ignored — the hop-locked leg is `granted`.
#[tokio::test]
async fn a_scoped_lockout_never_widens_the_accounts_budget() {
    let policy = LockoutPolicy::new(5, 300, 900);
    let store = Arc::new(InMemoryLockoutStore::new());
    let (scoped, table, _) = rig(|b| {
        b.lockout(store.clone() as Arc<dyn LockoutStore>, policy)
            .lockout_scope(LockoutScope::AccountAndHop)
    });
    table.add("alice", PASSWORD);

    // Five failures from one hop lock the account for every hop…
    for _ in 0..5 {
        let _ = scoped
            .password_login("alice", "wrong", Some("192.0.2.10"))
            .await;
    }
    let other_hop = scoped
        .password_login("alice", PASSWORD, Some("192.0.2.20"))
        .await
        .unwrap();
    assert_eq!(
        shape(&other_hop),
        "locked",
        "another hop meets the account's lock"
    );

    // …and a hop bucket that filled up on its own also counts against the
    // account: reserving charges BOTH buckets, so no hop string mints a
    // fresh budget (that is the whole point of the double reservation).
    let now = Utc::now();
    for _ in 0..5 {
        // What `reserve_attempt` does for one attempt: charge both buckets.
        store
            .reserve(&LockKey::account("alice"), &policy, now)
            .await
            .unwrap();
        store
            .reserve(&LockKey::scoped("192.0.2.30", "alice"), &policy, now)
            .await
            .unwrap();
    }
    assert!(
        !matches!(
            store.status(&LockKey::account("alice"), now).await.unwrap(),
            LockStatus::Clear
        ),
        "the account bucket is charged by a hop-scoped flood"
    );
    let from_locked_hop = scoped
        .password_login("alice", PASSWORD, Some("192.0.2.30"))
        .await
        .unwrap();
    assert_eq!(shape(&from_locked_hop), "locked", "a locked hop is refused");
    // A correct password from yet another hop is still refused: the account
    // bucket carries the lock, which is exactly the property under test (a
    // hop string must not mint a fresh budget).
    let elsewhere = scoped
        .password_login("alice", PASSWORD, Some("192.0.2.40"))
        .await
        .unwrap();
    assert_eq!(
        shape(&elsewhere),
        "locked",
        "no hop escapes a locked account"
    );

    // Under the default scope the hop names no bucket: one lock for all.
    let (plain, table, _) = rig(|b| {
        b.lockout(
            Arc::new(InMemoryLockoutStore::new()),
            LockoutPolicy::new(1, 300, 900),
        )
    });
    table.add("alice", PASSWORD);
    let _ = plain
        .password_login("alice", "wrong", Some("192.0.2.10"))
        .await;
    let other = plain
        .password_login("alice", PASSWORD, Some("192.0.2.20"))
        .await
        .unwrap();
    assert_eq!(shape(&other), "locked");
}

/// The pipeline reads one clock. A fixed one drives the window: the block ends
/// exactly when the recorded instant passes, with no sleeping.
#[tokio::test]
async fn a_fixed_clock_drives_the_lockout_window() {
    let now = Arc::new(std::sync::Mutex::new(Utc::now()));
    let clock = {
        let now = Arc::clone(&now);
        move || *now.lock().unwrap()
    };
    let (pipeline, table, _) = rig(|b| {
        b.lockout(
            Arc::new(InMemoryLockoutStore::new()),
            LockoutPolicy::new(1, 10, 0),
        )
        .clock(clock)
    });
    table.add("alice", PASSWORD);
    let _ = pipeline.password_login("alice", "wrong", None).await;
    let locked = pipeline
        .password_login("alice", PASSWORD, None)
        .await
        .unwrap();
    assert_eq!(shape(&locked), "locked");
    *now.lock().unwrap() += Duration::seconds(9);
    let still = pipeline
        .password_login("alice", PASSWORD, None)
        .await
        .unwrap();
    assert_eq!(shape(&still), "locked");
    *now.lock().unwrap() += Duration::seconds(2);
    let after = pipeline
        .password_login("alice", PASSWORD, None)
        .await
        .unwrap();
    assert_eq!(shape(&after), "granted", "the window rolled over at t+10s");
}

// ------------------------------------------------------------------
// Pending journey
// ------------------------------------------------------------------

/// A wrong proof is refused with a fresh token, a step that still needs more
/// issues a new token and spends the old one, the journey then completes with
/// the `acr` its factors earn, and a token that was never issued gets the same
/// answer as a spent one.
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

    // Wrong proof: refused with a fresh token.
    let (left, fresh) = retry_token(
        pipeline
            .complete_login(&token, &Presented::Otp, "wrong", Some("h"))
            .await
            .unwrap(),
    );
    assert_eq!(left, MAX_PENDING_ATTEMPTS - 1);
    assert_ne!(fresh, token);
    let step = pipeline
        .complete_login(&fresh, &Presented::Otp, TOTP, Some("h"))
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
    assert_ne!(second, fresh, "a new token is issued");
    assert_eq!(second.len(), 64, "256 bits of hex");

    // Every earlier token is spent; the new one finishes the journey.
    for spent in [&token, &fresh] {
        assert!(refused_with!(
            pipeline
                .complete_login(spent, &Presented::Otp, TOTP, Some("h"))
                .await,
            LoginError::InvalidPending
        ));
    }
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

/// Five wrong proofs void the pending journey: the fifth comes back with no
/// token, and even the right code on the last token is simply unknown.
#[tokio::test]
async fn a_pending_login_is_voided_after_five_wrong_proofs() {
    let totp = Arc::new(Totp::default());
    // A lockout budget wide enough that the void, not the lock, is what this
    // test measures.
    let (pipeline, table, _) = rig(|b| {
        b.lockout(
            Arc::new(InMemoryLockoutStore::new()),
            LockoutPolicy::new(50, 300, 900),
        )
        .mfa(two_factor(), totp.clone(), pending(), five_minutes())
    });
    table.add("alice", PASSWORD);
    totp.enroll("alice");
    let mut token = needs_token(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
    )
    .await;

    for left in (1..MAX_PENDING_ATTEMPTS).rev() {
        let (attempts_left, fresh) = retry_token(
            pipeline
                .complete_login(&token, &Presented::Otp, "000000", None)
                .await
                .unwrap(),
        );
        assert_eq!(attempts_left, left);
        token = fresh;
    }
    assert_eq!(
        pipeline
            .complete_login(&token, &Presented::Otp, "000000", None)
            .await
            .unwrap(),
        FactorOutcome::Rejected {
            attempts_left: 0,
            pending_token: None,
        },
        "the fifth wrong proof voids the journey"
    );
    assert!(refused_with!(
        pipeline
            .complete_login(&token, &Presented::Otp, TOTP, None)
            .await,
        LoginError::InvalidPending
    ));
}

/// A refused proof spends the old token before it issues a new one, so two
/// concurrent presentations of one token cannot both be honoured: exactly one
/// is `Rejected` with a fresh token, the other finds the token already gone.
///
/// Negative control (applied and seen red): re-parking under the *same*
/// token — the loser's re-park collides with the winner's live entry and
/// surfaces as `Port(...)`, or the token is honoured twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_concurrent_second_presentation_of_a_refused_token_is_simply_unknown() {
    let totp = Arc::new(Totp::default());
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

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let pipeline = pipeline.clone();
        let token = token.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            pipeline
                .complete_login(&token, &Presented::Otp, "000000", None)
                .await
        }));
    }
    let mut rejected = 0;
    let mut unknown = 0;
    let mut fresh = None;
    for handle in handles {
        match handle.await.unwrap() {
            Ok(outcome @ FactorOutcome::Rejected { .. }) => {
                rejected += 1;
                fresh = Some(outcome);
            }
            Err(LoginError::InvalidPending) => unknown += 1,
            other => panic!("unexpected: {other:?}"),
        }
    }
    assert_eq!(rejected, 1, "exactly one presentation is honoured");
    assert_eq!(unknown, 1, "the other finds the token spent");
    let (_, fresh) = retry_token(fresh.expect("one fresh token"));
    assert!(matches!(
        pipeline
            .complete_login(&fresh, &Presented::Otp, TOTP, None)
            .await
            .unwrap(),
        FactorOutcome::Granted { .. }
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
/// run), an old journey still cannot be continued.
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
            JourneyPurpose::Login,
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

/// A change with no second factor demanded writes the rotated state and the
/// old password stops working at once; a wrong current password changes
/// nothing; a weak new password is refused before anything is written.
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

    assert_eq!(
        pipeline
            .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
            .await
            .unwrap(),
        PasswordChangeOutcome::Changed
    );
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
/// the current password, so it takes an attempt slot and is gated by the lock.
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

/// A change on a second-factor account is parked until the factor is proven:
/// knowing the current password is not enough to replace it. Nothing is
/// written at the parking, the old password keeps working meanwhile, and the
/// written change retires it at once.
///
/// Negative controls (applied and seen red): the change written at once for an
/// MFA account (`left: "needs_factor"` / `right: "changed"`); the parked
/// change completing without `set_password` (the old password still logs in).
#[tokio::test]
async fn a_password_change_on_a_second_factor_account_is_parked_until_the_factor_is_proven() {
    let totp = Arc::new(Totp::default());
    let audit = Arc::new(MemoryLoginAuditSink::new());
    let (pipeline, table, states) = rig(|b| {
        b.mfa(two_factor(), totp.clone(), pending(), five_minutes())
            .audit(audit.clone())
    });
    table.add("alice", PASSWORD);
    totp.enroll("alice");

    let parked = pipeline
        .change_password("alice", PASSWORD, OTHER_PASSWORD, None)
        .await
        .unwrap();
    assert_eq!(
        change_shape(&parked),
        "needs_factor",
        "an MFA account's change is not written on the password alone: {parked:?}"
    );
    let token = change_token(parked.clone()).await;
    assert_eq!(
        parked,
        PasswordChangeOutcome::NeedsFactor {
            pending_token: token.clone(),
            missing: vec![Factor::Otp],
        }
    );
    // Nothing written: the old password still works, the new one does not.
    assert!(matches!(
        pipeline
            .password_login("alice", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::NeedsFactor { .. }
    ));
    assert!(refused_with!(
        pipeline.password_login("alice", OTHER_PASSWORD, None).await,
        LoginError::InvalidCredentials
    ));
    assert!(!audit
        .events()
        .iter()
        .any(|e| matches!(e, LoginEvent::PasswordChanged { .. })));

    // A wrong proof is refused with a fresh token, still nothing written.
    let (_, fresh) = retry_token(
        pipeline
            .complete_login(&token, &Presented::Otp, "000000", None)
            .await
            .unwrap(),
    );
    assert!(refused_with!(
        pipeline.password_login("alice", OTHER_PASSWORD, None).await,
        LoginError::InvalidCredentials
    ));
    // The right proof writes the change…
    assert_eq!(
        pipeline
            .complete_login(&fresh, &Presented::Otp, TOTP, None)
            .await
            .unwrap(),
        FactorOutcome::PasswordChanged {
            account: "alice".to_owned(),
            amr: vec!["pwd".to_owned(), "otp".to_owned()],
            acr: Some("urn:c:2fa".to_owned()),
        }
    );
    assert!(!states.get("alice").await.unwrap().unwrap().is_initial());
    assert!(audit
        .events()
        .iter()
        .any(|e| matches!(e, LoginEvent::PasswordChanged { .. })));
    // …and the old password is dead at once.
    assert!(refused_with!(
        pipeline.password_login("alice", PASSWORD, None).await,
        LoginError::InvalidCredentials
    ));
    assert!(matches!(
        pipeline
            .password_login("alice", OTHER_PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::NeedsFactor { .. }
    ));
    // Under the same policy an account with no enrolled factor is told to
    // enroll, and nothing is written.
    table.add("bob", PASSWORD);
    assert_eq!(
        pipeline
            .change_password("bob", PASSWORD, OTHER_PASSWORD, None)
            .await
            .unwrap(),
        PasswordChangeOutcome::NeedsEnrollment {
            missing: vec![Factor::Otp],
        }
    );
    assert!(matches!(
        pipeline
            .password_login("bob", PASSWORD, None)
            .await
            .unwrap(),
        LoginOutcome::NeedsEnrollment { .. }
    ));
}

// ------------------------------------------------------------------
// Audit
// ------------------------------------------------------------------

/// No event the pipeline emits carries a password, a proof or a pending
/// token, in serialized form — so a sink may persist or log them raw.
///
/// Negative control (applied and seen red): a `secret` field on
/// `PasswordRejected` carrying the real password.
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

    // Rejected password, unknown account, parked login, refused proof with its
    // fresh token, grant, hop mismatch, parked change, refused change, change:
    // every event the flows emit.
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
    let (_, fresh) = retry_token(
        pipeline
            .complete_login(&token, &Presented::Otp, "111111", Some("h"))
            .await
            .unwrap(),
    );
    let _ = pipeline
        .complete_login(&fresh, &Presented::Otp, TOTP, Some("h"))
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
    let change = change_token(
        pipeline
            .change_password("alice", PASSWORD, OTHER_PASSWORD, Some("h"))
            .await
            .unwrap(),
    )
    .await;
    let _ = pipeline
        .complete_login(&change, &Presented::Otp, TOTP, Some("h"))
        .await;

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
        fresh.as_str(),
        second.as_str(),
        change.as_str(),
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
        async fn status(&self, _key: &LockKey, _now: DateTime<Utc>) -> anyhow::Result<LockStatus> {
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
    assert_eq!(
        table.verify_calls(),
        0,
        "fail-closed before any credential work"
    );

    let unverifiable = LoginPipeline::builder(Arc::new(NoVerifier)).build();
    assert!(matches!(
        unverifiable.password_login("alice", PASSWORD, None).await,
        Err(LoginError::Port(_))
    ));
}
