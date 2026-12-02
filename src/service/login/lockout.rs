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
/// 1. **Fixed window, exactly as [`InMemoryLockoutStore`].** `record_failure`
///    counts one failure for the key under `policy`, and answers
///    [`LockedUntil`](LockStatus::LockedUntil) **only** when the key was
///    already blocked when the call arrived (so a racing replica's failure that
///    closed the window is seen by this one); a failure that merely reaches the
///    limit answers [`Clear`](LockStatus::Clear) and the block is observed by
///    the next call. This is what the limiter has always done, and the login
///    pipeline's error shape depends on it: the attempt that trips the limit
///    is a wrong password like any other, never a different answer.
/// 2. **`status` is a pure read.** It never counts, never resets and never
///    extends anything; it consults the store's own clock for whether a
///    recorded block still holds.
/// 3. **Atomic counting.** Two concurrent `record_failure`s for one key must
///    both be counted; a read-then-write in two statements is not.
/// 4. **`clear` forgets.** Only ever called once the identity is proven; see
///    the pipeline's step order.
///
/// # Errors
///
/// Storage failures, as whatever the backend produced. Callers treat every
/// `Err` as fail-closed (the login is refused), so an implementation must not
/// report "unreachable" as [`Clear`](LockStatus::Clear).
#[async_trait]
pub trait LockoutStore: Send + Sync {
    /// Whether `key` is blocked right now, by the store's clock.
    ///
    /// Only the login pipeline peeks; the limiter learns of a block from
    /// `record_failure` itself.
    #[cfg_attr(not(feature = "login-pipeline"), allow(dead_code))]
    async fn status(&self, key: &LockKey) -> Result<LockStatus>;

    /// Count one failure for `key` at `now` under `policy`.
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
/// **Clock.** `record_failure` uses the `now` the caller passes (the trait's
/// contract, so a caller's clock decides and the rule is testable without
/// sleeping); `status` has no clock parameter and reads the wall clock. Both
/// are wall-clock instants rather than a monotonic source, because a value that
/// is to be persisted in a table and compared across replicas can only be a
/// timestamp; a clock that jumps backwards lengthens a block and never
/// shortens one.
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
    /// A block is reported only while its recorded end is still ahead.
    async fn status(&self, key: &LockKey) -> Result<LockStatus> {
        let now = Utc::now();
        let entries = self.entries.read().await;
        Ok(entries
            .get(key.as_str())
            .and_then(|entry| entry.locked_until)
            .filter(|until| now < *until)
            .map_or(LockStatus::Clear, LockStatus::LockedUntil))
    }

    /// The fixed window, under one write lock so concurrent failures all count.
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
        // failure and is reset once the whole span has elapsed, or once the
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
            // Already blocked when this call arrived: report it, count nothing.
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

    fn at(secs: i64) -> DateTime<Utc> {
        Utc::now() + Duration::seconds(secs)
    }

    /// The shape the limiter and the pipeline both rely on: the attempt that
    /// reaches the limit is still `Clear`; the block shows on the next call.
    #[tokio::test]
    async fn the_limit_is_observed_after_the_last_counted_failure_not_on_it() {
        let store = InMemoryLockoutStore::new();
        let key = LockKey::account("alice");
        let policy = LockoutPolicy::new(2, 300, 900);
        let now = Utc::now();
        assert_eq!(
            store.record_failure(&key, &policy, now).await.unwrap(),
            LockStatus::Clear
        );
        assert_eq!(
            store.record_failure(&key, &policy, now).await.unwrap(),
            LockStatus::Clear,
            "the failure that reaches the limit is counted, not reported"
        );
        assert_eq!(
            store.status(&key).await.unwrap(),
            LockStatus::LockedUntil(now + policy.total_window())
        );
        // A further failure on a blocked key changes nothing and is refused.
        assert_eq!(
            store.record_failure(&key, &policy, at(1)).await.unwrap(),
            LockStatus::LockedUntil(now + policy.total_window())
        );
    }

    /// `status` reads the clock: a block whose span has elapsed is `Clear`
    /// without any call having reset it.
    #[tokio::test]
    async fn a_block_ends_on_its_own() {
        let store = InMemoryLockoutStore::new();
        let key = LockKey::account("alice");
        let policy = LockoutPolicy::new(1, 1, 0);
        let opened = Utc::now() - Duration::seconds(5);
        store.record_failure(&key, &policy, opened).await.unwrap();
        assert_eq!(store.status(&key).await.unwrap(), LockStatus::Clear);
        // And the next failure starts a fresh window.
        assert_eq!(
            store
                .record_failure(&key, &policy, Utc::now())
                .await
                .unwrap(),
            LockStatus::Clear
        );
    }

    #[tokio::test]
    async fn a_window_that_passed_below_the_limit_starts_over() {
        let store = InMemoryLockoutStore::new();
        let key = LockKey::account("alice");
        let policy = LockoutPolicy::new(3, 60, 60);
        let opened = Utc::now() - Duration::seconds(61);
        store.record_failure(&key, &policy, opened).await.unwrap();
        store.record_failure(&key, &policy, opened).await.unwrap();
        // Past the window with two of three failures: the window is reset, so
        // this is failure one of a new window, not three of three.
        assert_eq!(
            store
                .record_failure(&key, &policy, Utc::now())
                .await
                .unwrap(),
            LockStatus::Clear
        );
        assert_eq!(store.status(&key).await.unwrap(), LockStatus::Clear);
        assert_eq!(
            store
                .record_failure(&key, &policy, Utc::now())
                .await
                .unwrap(),
            LockStatus::Clear,
            "two more are needed in the new window"
        );
        assert_eq!(
            store
                .record_failure(&key, &policy, Utc::now())
                .await
                .unwrap(),
            LockStatus::Clear
        );
        assert!(matches!(
            store.status(&key).await.unwrap(),
            LockStatus::LockedUntil(_)
        ));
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
        assert_eq!(store.status(&key).await.unwrap(), LockStatus::Clear);
        let policy = LockoutPolicy::new(1, 300, 900);
        store
            .record_failure(&key, &policy, Utc::now())
            .await
            .unwrap();
        store.clear(&key).await.unwrap();
        assert_eq!(store.status(&key).await.unwrap(), LockStatus::Clear);
        assert!(store.is_empty().await);
        // Normalized: a clear under one spelling clears every spelling.
        store
            .record_failure(&key, &policy, Utc::now())
            .await
            .unwrap();
        store.clear(&LockKey::account("ALICE")).await.unwrap();
        assert_eq!(store.status(&key).await.unwrap(), LockStatus::Clear);
    }
}
