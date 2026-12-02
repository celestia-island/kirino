//! Account lockout as a port: the fixed-window bucket rule behind a trait a
//! host can back with a table, so a lockout outlives the process and counts
//! across replicas.
//!
//! The rule itself is the one [`LoginRateLimiter`](super::LoginRateLimiter)
//! has always applied — a key accumulates failures; after `max_attempts`
//! failures within `window_secs` it stays blocked until `window_secs +
//! lockout_secs` have elapsed since the window opened — but the state used to
//! live in the limiter's own `HashMap`, which meant N replicas allowed N times
//! the attempts and a restart cleared every lockout. [`LockoutStore`] is that
//! state behind a trait; [`InMemoryLockoutStore`] is the reference
//! implementation the limiter wraps, and a deployment that needs the guarantee
//! to span replicas mirrors the trait with a table (the same shape kirino's
//! other store traits take).
//!
//! The module is private and compiled unconditionally: the limiter is
//! unconditional, so its bucket logic must be too. The login pipeline
//! re-exports the types as its lockout port
//! (`kirino::service::login::pipeline::{LockoutStore, ...}`).

use std::{collections::HashMap, sync::Arc};

use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use async_trait::async_trait;

/// Default ceiling on how many keys an [`InMemoryLockoutStore`] tracks.
///
/// At the cap the store first drops buckets whose window has fully elapsed and
/// then inserts the new key unconditionally, so this is a memory-hygiene bound,
/// not a hard ceiling: a burst of distinct usernames (credential stuffing, or a
/// scanner walking the namespace) keeps every live bucket and can push the map
/// past 10k. Keys are attacker-supplied and, on the login path, only trimmed -
/// the number of distinct keys is not bounded by the user table, and neither is
/// key length, so both are unbounded inputs and the real ceiling is process
/// memory. Because only elapsed buckets are pruned, the cap can never shorten
/// an active lockout: the failure mode it permits is memory growth, not a
/// weakened block. 10k matches the in-memory audit sink and TTL permission
/// cache defaults, so one process's in-memory security state has a single
/// predictable ceiling; the number itself has no recorded derivation and is to
/// be confirmed with security review before being treated as a DoS control.
pub const DEFAULT_CAP: usize = 10_000;

/// The three numbers of the fixed-window rule.
///
/// `max_attempts` failures within `window_secs` block the key until
/// `window_secs + lockout_secs` have elapsed since the window opened. The
/// numbers are policy, not derived constants: size them from the legitimate
/// retry rate against the online guessing budget the deployment accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockoutPolicy {
    /// Failures allowed inside one window before the key is blocked.
    pub max_attempts: u32,
    /// How long the window stays open from the first counted failure.
    pub window_secs: u64,
    /// How much longer the block lasts once the window has passed.
    pub lockout_secs: u64,
}

impl LockoutPolicy {
    /// A policy of `max_attempts` failures per `window_secs`, then a block of
    /// `lockout_secs` on top of the window.
    #[must_use]
    pub const fn new(max_attempts: u32, window_secs: u64, lockout_secs: u64) -> Self {
        Self {
            max_attempts,
            window_secs,
            lockout_secs,
        }
    }

    /// The whole span a window can affect: `window_secs + lockout_secs`.
    ///
    /// Saturating, so an absurd configuration lengthens the block rather than
    /// overflowing into a short one (or panicking): chrono's span is bounded
    /// by its milliseconds, and anything past that is clamped to the maximum.
    #[must_use]
    pub fn total_window(&self) -> Duration {
        seconds(self.window_secs.saturating_add(self.lockout_secs))
    }

    /// The counting window alone. Saturating as [`total_window`](Self::total_window).
    #[must_use]
    pub fn window(&self) -> Duration {
        seconds(self.window_secs)
    }
}

/// The bucket a lockout is counted in.
///
/// A key is a plain string so every backend can store it as one column. Two
/// constructors cover the two scopes a deployment counts in:
///
/// - [`LockKey::account`] — one bucket per account name, trimmed and
///   case-folded exactly as [`LoginRateLimiter`](super::LoginRateLimiter)
///   always did, so `Admin`, `ADMIN ` and `admin` share one lockout and no
///   call site can forget to fold them. (The account lookup itself stays
///   exact-match; only the bucket collapses.)
/// - [`LockKey::scoped`] — one bucket per (scope, account), for a deployment
///   that counts a client's attempts separately (`hop|username`).
///
/// Either part is normalized the same way; the separator `|` cannot occur in a
/// normalized scope or account without being part of the name itself.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LockKey {
    raw: String,
}

impl LockKey {
    /// One bucket per account, whatever the spelling the client used.
    #[must_use]
    pub fn account(account: &str) -> Self {
        Self {
            raw: normalize(account),
        }
    }

    /// One bucket per (scope, account): a client-scoped lockout.
    ///
    /// Only the login pipeline keys by scope; the limiter always uses
    /// [`account`](Self::account).
    #[cfg_attr(not(feature = "login-pipeline"), allow(dead_code))]
    #[must_use]
    pub fn scoped(scope: &str, account: &str) -> Self {
        Self {
            raw: format!("{}|{}", normalize(scope), normalize(account)),
        }
    }

    /// The normalized bucket string, as a backend would store it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl std::fmt::Display for LockKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.raw)
    }
}

fn normalize(part: &str) -> String {
    part.trim().to_lowercase()
}

/// A span of whole seconds, clamped to chrono's maximum rather than
/// overflowing it.
fn seconds(secs: u64) -> Duration {
    u64_to_i64(secs)
        .and_then(Duration::try_seconds)
        .unwrap_or(Duration::MAX)
}

fn u64_to_i64(secs: u64) -> Option<i64> {
    i64::try_from(secs).ok()
}

/// Whether a key may try again.
///
/// There is no "unknown key" state: a key with no bucket, one whose window has
/// passed, and one that was never counted are all [`Clear`](Self::Clear), so
/// the answer never reveals whether an account has failed before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockStatus {
    /// The key may try.
    Clear,
    /// The key is blocked until this instant.
    LockedUntil(DateTime<Utc>),
}

/// Lockout state, behind a trait so a deployment can share it across replicas.
///
/// # Contract an implementation must honour
///
/// 1. **`reserve` is the attempt slot, taken before the attempt.** It is one
///    atomic step: if the key already holds `max_attempts` counted attempts in
///    its window, answer [`LockedUntil`](LockStatus::LockedUntil) and count
///    nothing; otherwise count one attempt and answer
///    [`Clear`](LockStatus::Clear). The attempt that *reaches* the limit still
///    proceeds — its slot was free when it was taken — and the next one is
///    refused. These are the numbers the in-process limiter has always had
///    (five wrong passwords are checked, the sixth is not), and the login
///    pipeline's error shape depends on them: the attempt that trips the limit
///    is a wrong password like any other, never a different answer. A policy
///    of `max_attempts == 0` refuses the first attempt.
/// 2. **`record_failure` is the same arithmetic, after the fact.** It exists
///    for the one place a failure cannot be pre-paid: a wrong factor proof on
///    a pending login, where the pending token is already a single-flight
///    credential (its claim is an atomic compare-and-swap, so concurrent
///    guesses cannot amplify) and the count is a bookkeeping consequence.
///    Never use it on a path that verifies a password.
/// 3. **The caller's clock decides.** Every method takes `now`; the store
///    reads no clock of its own, so a test can drive a window without sleeping
///    and a replica compares against the same instant the pipeline used for
///    the rest of the sign-in. Timestamps are wall-clock, because a value that
///    is to be persisted in a table and compared across replicas can only be a
///    timestamp: a clock that steps backwards lengthens a block, and one that
///    jumps forward ends it early.
/// 4. **`status` is a pure read.** It never counts, never resets and never
///    extends anything.
/// 5. **Atomic counting.** Two concurrent `reserve`s for one key must both be
///    decided against the same count; a read-then-write in two statements is
///    not — it is the concurrency hole the "reserve first" order exists to
///    close.
/// 6. **`clear` forgets.** Only ever called once the identity is proven; see
///    the pipeline's step order.
///
/// # Errors
///
/// Storage failures, as whatever the backend produced. Callers treat every
/// `Err` as fail-closed (the sign-in is refused), so an implementation must not
/// report "unreachable" as [`Clear`](LockStatus::Clear).
#[async_trait]
pub trait LockoutStore: Send + Sync {
    /// Whether `key` is blocked at `now`. A pure read.
    #[cfg_attr(not(feature = "login-pipeline"), allow(dead_code))]
    async fn status(&self, key: &LockKey, now: DateTime<Utc>) -> Result<LockStatus>;

    /// Take the attempt slot for `key` at `now`: refused if the key is
    /// already blocked, counted otherwise. One atomic step.
    ///
    /// Provided over [`record_failure`](Self::record_failure), which has the
    /// same window arithmetic; a host implements the one it can make atomic
    /// and gets the other.
    async fn reserve(
        &self,
        key: &LockKey,
        policy: &LockoutPolicy,
        now: DateTime<Utc>,
    ) -> Result<LockStatus> {
        self.record_failure(key, policy, now).await
    }

    /// Count one failure for `key` at `now` under `policy`, after it happened.
    /// Only for the pending-factor path; see the contract.
    async fn record_failure(
        &self,
        key: &LockKey,
        policy: &LockoutPolicy,
        now: DateTime<Utc>,
    ) -> Result<LockStatus>;

    /// Forget `key`'s failures, clearing any active block.
    async fn clear(&self, key: &LockKey) -> Result<()>;
}

struct LockEntry {
    attempts: u32,
    window_start: DateTime<Utc>,
    /// Set once the count reaches the policy's limit; `None` otherwise.
    locked_until: Option<DateTime<Utc>>,
}

/// Process-local [`LockoutStore`]; the reference implementation, and what
/// [`LoginRateLimiter`](super::LoginRateLimiter) wraps.
///
/// **Clock.** The store reads no clock: every method decides by the `now` the
/// caller passes. The limiter passes the wall clock, so its counting, window
/// and error text are the ones it has always had — but its time source is no
/// longer the monotonic `Instant` of the original in-process map and is now a
/// timestamp, which is what a value shared across replicas has to be. A clock
/// that steps backwards lengthens a block and never shortens one; a clock
/// that jumps forward ends a block early.
///
/// **Replica scope.** Share one instance through an `Arc` to let limiters in
/// one process count together; a deployment with more than one replica needs a
/// table-backed [`LockoutStore`], otherwise each replica allows the full
/// attempt budget and a restart clears every block.
#[derive(Clone)]
pub struct InMemoryLockoutStore {
    entries: Arc<RwLock<HashMap<String, LockEntry>>>,
    cap: usize,
}

impl InMemoryLockoutStore {
    /// Non-blocking read of the failure count under `key`, for tests that
    /// must observe the bucket from inside a synchronous hook (the credential
    /// verifier) without awaiting. `None` means the lock was contended, so the
    /// caller cannot conclude anything from that sample.
    #[cfg(test)]
    pub(crate) fn peek_failures(&self, key: &LockKey) -> Option<u32> {
        self.entries
            .try_read()
            .ok()
            .and_then(|map| map.get(key.as_str()).map(|e| e.attempts))
    }
}

impl Default for InMemoryLockoutStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryLockoutStore {
    /// An empty store with the default capacity cap (`DEFAULT_CAP`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CAP)
    }

    /// An empty store with an explicit ceiling on tracked keys.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            cap,
        }
    }

    /// How many keys are currently tracked (tests / metrics).
    #[cfg_attr(not(feature = "login-pipeline"), allow(dead_code))]
    pub async fn len(&self) -> usize {
        self.entries.read().await.len()
    }

    /// Whether no key is tracked (tests / metrics).
    #[cfg_attr(not(feature = "login-pipeline"), allow(dead_code))]
    pub async fn is_empty(&self) -> bool {
        self.entries.read().await.is_empty()
    }
}

#[async_trait]
impl LockoutStore for InMemoryLockoutStore {
    /// A block is reported only while its recorded end is still ahead of `now`.
    async fn status(&self, key: &LockKey, now: DateTime<Utc>) -> Result<LockStatus> {
        let entries = self.entries.read().await;
        Ok(entries
            .get(key.as_str())
            .and_then(|entry| entry.locked_until)
            .filter(|until| now < *until)
            .map_or(LockStatus::Clear, LockStatus::LockedUntil))
    }

    /// The fixed window, under one write lock so concurrent attempts are
    /// decided against one count.
    async fn record_failure(
        &self,
        key: &LockKey,
        policy: &LockoutPolicy,
        now: DateTime<Utc>,
    ) -> Result<LockStatus> {
        let mut entries = self.entries.write().await;

        // Memory hygiene only: at the cap, shed buckets whose whole span has
        // elapsed, then insert regardless (see `DEFAULT_CAP`).
        if entries.len() >= self.cap {
            let total_window = policy.total_window();
            entries
                .retain(|_, entry| now.signed_duration_since(entry.window_start) <= total_window);
        }

        let entry = entries.entry(key.as_str().to_owned()).or_insert(LockEntry {
            attempts: 0,
            window_start: now,
            locked_until: None,
        });

        let elapsed = now.signed_duration_since(entry.window_start);
        let total_window = policy.total_window();
        let window = policy.window();

        // The window is fixed, not sliding: it opens on the first counted
        // attempt and is reset once the whole span has elapsed, or once the
        // window has passed with fewer than the limit.
        let should_reset =
            elapsed > total_window || (elapsed > window && entry.attempts < policy.max_attempts);
        if should_reset {
            entry.attempts = 0;
            entry.window_start = now;
            entry.locked_until = None;
        }

        if entry.attempts >= policy.max_attempts {
            let until = entry.window_start + total_window;
            // Already at the limit when this call arrived: refuse it, count
            // nothing. (With `max_attempts == 0` this is every call.)
            if now < until {
                return Ok(LockStatus::LockedUntil(until));
            }
            // The block has elapsed in full: start over.
            entry.attempts = 0;
            entry.window_start = now;
            entry.locked_until = None;
        }

        entry.attempts += 1;
        if entry.attempts >= policy.max_attempts {
            entry.locked_until = Some(entry.window_start + total_window);
        }
        Ok(LockStatus::Clear)
    }

    /// Forgets the bucket, block included.
    async fn clear(&self, key: &LockKey) -> Result<()> {
        self.entries.write().await.remove(key.as_str());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    /// One instant per test, moved by explicit offsets: the store reads no
    /// clock, so nothing here sleeps.
    fn t(secs: i64) -> DateTime<Utc> {
        // A fixed base: assertions compare instants across several `t(..)`
        // calls, so deriving each from `Utc::now()` makes the two sides
        // differ by the microseconds the calls take.
        DateTime::from_timestamp(1_700_000_000, 0).expect("valid base instant")
            + Duration::seconds(secs)
    }

    /// The shape the limiter and the pipeline both rely on: the attempt that
    /// reaches the limit still gets its slot; the block shows on the next one,
    /// and that one is refused without being counted.
    #[tokio::test]
    async fn the_limit_is_observed_after_the_last_counted_attempt_not_on_it() {
        let store = InMemoryLockoutStore::new();
        let key = LockKey::account("alice");
        let policy = LockoutPolicy::new(2, 300, 900);
        assert_eq!(
            store.reserve(&key, &policy, t(0)).await.unwrap(),
            LockStatus::Clear
        );
        assert_eq!(
            store.reserve(&key, &policy, t(1)).await.unwrap(),
            LockStatus::Clear,
            "the attempt that reaches the limit gets its slot"
        );
        assert_eq!(
            store.status(&key, t(1)).await.unwrap(),
            LockStatus::LockedUntil(t(0) + policy.total_window())
        );
        // A further attempt on a blocked key is refused and changes nothing.
        assert_eq!(
            store.reserve(&key, &policy, t(2)).await.unwrap(),
            LockStatus::LockedUntil(t(0) + policy.total_window())
        );
        assert_eq!(
            store.record_failure(&key, &policy, t(2)).await.unwrap(),
            LockStatus::LockedUntil(t(0) + policy.total_window()),
            "the after-the-fact count is the same arithmetic"
        );
    }

    /// A block ends on its own at the instant it was recorded to end, with no
    /// call having reset it, and the next attempt opens a fresh window.
    #[tokio::test]
    async fn a_block_ends_on_its_own() {
        let store = InMemoryLockoutStore::new();
        let key = LockKey::account("alice");
        let policy = LockoutPolicy::new(1, 60, 60);
        store.reserve(&key, &policy, t(0)).await.unwrap();
        assert_eq!(
            store.status(&key, t(119)).await.unwrap(),
            LockStatus::LockedUntil(t(120))
        );
        assert_eq!(store.status(&key, t(120)).await.unwrap(), LockStatus::Clear);
        assert_eq!(
            store.reserve(&key, &policy, t(120)).await.unwrap(),
            LockStatus::Clear
        );
        assert_eq!(
            store.status(&key, t(121)).await.unwrap(),
            LockStatus::LockedUntil(t(240))
        );
    }

    #[tokio::test]
    async fn a_window_that_passed_below_the_limit_starts_over() {
        let store = InMemoryLockoutStore::new();
        let key = LockKey::account("alice");
        let policy = LockoutPolicy::new(3, 60, 60);
        store.reserve(&key, &policy, t(0)).await.unwrap();
        store.reserve(&key, &policy, t(1)).await.unwrap();
        // Past the window with two of three attempts: the window is reset, so
        // this is attempt one of a new window, not three of three.
        assert_eq!(
            store.reserve(&key, &policy, t(61)).await.unwrap(),
            LockStatus::Clear
        );
        assert_eq!(store.status(&key, t(61)).await.unwrap(), LockStatus::Clear);
        assert_eq!(
            store.reserve(&key, &policy, t(62)).await.unwrap(),
            LockStatus::Clear
        );
        assert_eq!(
            store.reserve(&key, &policy, t(63)).await.unwrap(),
            LockStatus::Clear,
            "two more were needed in the new window"
        );
        assert_eq!(
            store.status(&key, t(63)).await.unwrap(),
            LockStatus::LockedUntil(t(61) + policy.total_window())
        );
    }

    /// `max_attempts == 0` refuses the very first attempt: the limiter's
    /// historical reading of the degenerate policy, not "unlimited".
    #[tokio::test]
    async fn a_zero_attempt_policy_refuses_the_first_attempt() {
        let store = InMemoryLockoutStore::new();
        let key = LockKey::account("alice");
        let policy = LockoutPolicy::new(0, 300, 900);
        assert_eq!(
            store.reserve(&key, &policy, t(0)).await.unwrap(),
            LockStatus::LockedUntil(t(0) + policy.total_window())
        );
        assert_eq!(
            store.record_failure(&key, &policy, t(1)).await.unwrap(),
            LockStatus::LockedUntil(t(0) + policy.total_window())
        );
    }

    /// A clock that steps backwards never shortens a block; one that jumps
    /// forward ends it early. The store decides by the instant it is given.
    #[tokio::test]
    async fn a_backwards_clock_lengthens_a_block_and_a_forward_one_ends_it() {
        let store = InMemoryLockoutStore::new();
        let key = LockKey::account("alice");
        let policy = LockoutPolicy::new(1, 60, 60);
        store.reserve(&key, &policy, t(0)).await.unwrap();
        let until = t(120);
        assert_eq!(
            store.status(&key, t(-30)).await.unwrap(),
            LockStatus::LockedUntil(until)
        );
        assert_eq!(store.status(&key, until).await.unwrap(), LockStatus::Clear);
    }

    #[test]
    fn keys_fold_case_and_whitespace_and_scope_with_a_separator() {
        assert_eq!(LockKey::account(" Admin ").as_str(), "admin");
        assert_eq!(
            LockKey::account("ADMIN"),
            LockKey::account("admin"),
            "case variants share one bucket"
        );
        assert_eq!(
            LockKey::scoped(" 192.0.2.10 ", "Alice").as_str(),
            "192.0.2.10|alice"
        );
        assert_ne!(LockKey::scoped("a", "bob"), LockKey::scoped("b", "bob"));
        assert_ne!(LockKey::scoped("a", "bob"), LockKey::account("bob"));
        assert_eq!(LockKey::account("bob").to_string(), "bob");
    }

    #[test]
    fn the_total_window_saturates_instead_of_wrapping() {
        assert_eq!(
            LockoutPolicy::new(5, 300, 900).total_window(),
            Duration::seconds(1200)
        );
        assert_eq!(
            LockoutPolicy::new(5, u64::MAX, u64::MAX).total_window(),
            Duration::MAX
        );
        assert_eq!(LockoutPolicy::new(5, u64::MAX, 0).window(), Duration::MAX);
    }

    #[tokio::test]
    async fn clear_forgets_the_bucket_and_a_missing_key_is_clear() {
        let store = InMemoryLockoutStore::new();
        let key = LockKey::account("alice");
        assert_eq!(store.status(&key, t(0)).await.unwrap(), LockStatus::Clear);
        let policy = LockoutPolicy::new(1, 300, 900);
        store.reserve(&key, &policy, t(0)).await.unwrap();
        store.clear(&key).await.unwrap();
        assert_eq!(store.status(&key, t(1)).await.unwrap(), LockStatus::Clear);
        assert!(store.is_empty().await);
        // Normalized: a clear under one spelling clears every spelling.
        store.reserve(&key, &policy, t(2)).await.unwrap();
        store.clear(&LockKey::account("ALICE")).await.unwrap();
        assert_eq!(store.status(&key, t(3)).await.unwrap(), LockStatus::Clear);
    }

    /// The atomicity the reserve-first order buys: of many concurrent
    /// attempts against a budget of five, exactly five get a slot.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_reserves_hand_out_exactly_the_budget() {
        let store = std::sync::Arc::new(InMemoryLockoutStore::new());
        let policy = LockoutPolicy::new(5, 300, 900);
        let now = t(0);
        let mut handles = Vec::new();
        for _ in 0..32 {
            let store = std::sync::Arc::clone(&store);
            handles.push(tokio::spawn(async move {
                matches!(
                    store
                        .reserve(&LockKey::account("alice"), &policy, now)
                        .await
                        .unwrap(),
                    LockStatus::Clear
                )
            }));
        }
        let mut slots = 0;
        for handle in handles {
            if handle.await.unwrap() {
                slots += 1;
            }
        }
        assert_eq!(slots, 5, "exactly the budget gets a slot");
    }
}
