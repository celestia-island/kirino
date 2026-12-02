//! Rate limiting as a port: the `Strategy::Throttle` the arbiter merely
//! *recommends* turned into an execution step a host runs.
//!
//! [`AuthorizationArbiter::authorize`](super::arbiter::AuthorizationArbiter::authorize)
//! attaches `Strategy::Throttle { max_rate_per_min }` to an allowed L3 verdict
//! and says in as many words that it does not rate-limit. An L3 verdict is
//! therefore an allow whether or not anything enforces that number, and a host
//! that ignores `mitigation` silently drives an L3 delegator at unlimited
//! speed. This module closes that gap with the same shape the login lockout
//! took ([`LockoutStore`](crate::service::login::pipeline::LockoutStore)):
//!
//! - a trait ([`RateLimitStore`]) that is the *state*, not the rule, so a
//!   deployment can back it with a table or Redis and have the budget count
//!   across replicas and survive a restart;
//! - one in-memory reference implementation ([`InMemoryRateLimitStore`]) whose
//!   `take` is a single atomic step under one write lock;
//! - the clock passed in by the caller, never read inside the store, so a test
//!   drives a window without sleeping;
//! - and above them [`ThrottleEnforcer`], which reads a verdict, asks the
//!   store, and answers [`ThrottleOutcome`] — the single place a host has to
//!   call to make the throttle real.
//!
//! # What this module does not decide
//!
//! The numbers are policy, not derived constants. `from_throttle` folds the
//! arbiter's `max_rate_per_min` into a 60-second window and changes nothing
//! else, so the default L3 budget is the arbiter's 30/min — which
//! `verdict.rs` records as having **no derivation in the repository** (basis
//! to be confirmed with security review). This module does not invent a
//! second number, and it does not prove the first one is right.
//!
//! Nor does it choose the counting dimension: [`KeyMode`] is the deployment's
//! call (see [`RateKey`]), because the two modes trade a shared budget against
//! a per-action budget and only the deployment knows which action mix its
//! delegators are supposed to have.

use std::{collections::HashMap, hash::Hash, sync::Arc};

use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use async_trait::async_trait;

use super::{
    metrics::ActionRequest,
    verdict::{AuthorizationVerdict, Strategy},
};
use crate::rbac::{
    audit::{AuditEntry, AuditLogger, AuditSubScores, AuditVerdict},
    shared::Shared,
};

/// Default ceiling on how many keys an [`InMemoryRateLimitStore`] tracks.
///
/// Same number and same reasoning as
/// [`DEFAULT_CAP`](crate::service::login::pipeline::InMemoryLockoutStore) (the
/// in-memory lockout bucket, the audit sink and the TTL permission cache all
/// use 10k, so one process's in-memory security state has a single predictable
/// ceiling). The number itself has no recorded derivation and is to be
/// confirmed with security review before being treated as a DoS control.
///
/// At the cap the store first drops buckets whose whole window has elapsed and
/// then inserts the new key unconditionally, so this is a memory-hygiene bound
/// rather than a hard ceiling: a burst of distinct delegator ids keeps every
/// live bucket and can push the map past 10k. Because only elapsed buckets are
/// pruned, the cap can never *shorten* an active limit -- the failure mode it
/// permits is memory growth, not a weakened throttle.
pub const DEFAULT_CAP: usize = 10_000;

/// The bucket a rate limit is counted in.
///
/// A key is a plain string so every backend can store it as one column, and it
/// is built from two dimensions -- the delegator (the subject) and optionally
/// the action -- because those are the two budgets a delegation policy is
/// normally written in. Construct one with [`RateKey::per_subject`] or
/// [`RateKey::per_subject_action`]; **which one the deployment should use is a
/// deployment policy** (see [`KeyMode`]), not something this type decides:
///
/// - [`per_subject`](Self::per_subject) -- one budget for everything the
///   delegator does. An agent that has spent its 30 actions reading logs also
///   may not write a file, so the budget bounds the delegator's total blast
///   radius. The cost is that a chatty but harmless action can starve a rare
///   important one.
/// - [`per_subject_action`](Self::per_subject_action) -- one budget per
///   (delegator, action). A read cannot starve a write, so the budget bounds
///   each action separately; the cost is that the delegator's *total* rate is
///   then `budget x number of distinct actions`, and a delegator that loops
///   over many action names gets more throughput, not less.
///
/// The subject is not normalized: unlike
/// [`LockKey`](crate::service::login::pipeline::LockKey) (whose account names
/// arrive from the network in arbitrary casing), the delegator id here is the
/// id the arbiter already used to look up trust and the anomaly detector, so
/// folding it would split one delegator's budget from its own trust record.
/// The separator `|` is not escaped, so a delegator id that itself contains `|`
/// could in principle collide with another (subject, action) pair; hosts that
/// mint delegator ids from user input must keep `|` out of them, exactly as
/// lock keys keep it out of scope names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RateKey {
    raw: String,
}

impl RateKey {
    /// One budget per delegator, shared by every action it takes.
    #[must_use]
    pub fn per_subject(delegator_id: &str) -> Self {
        Self {
            raw: delegator_id.to_owned(),
        }
    }

    /// One budget per (delegator, action) pair.
    #[must_use]
    pub fn per_subject_action(delegator_id: &str, action: &str) -> Self {
        Self {
            raw: format!("{delegator_id}|{action}"),
        }
    }

    /// The bucket string, as a backend would store it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl std::fmt::Display for RateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Which dimension [`ThrottleEnforcer`] counts a delegator's budget in.
///
/// The enforcer takes one of these at construction because the choice is a
/// deployment decision (see [`RateKey`]) and mixing the two at call sites is
/// how a budget silently becomes twice as large as the operator intended. Both
/// modes count the same policy: `max_per_window` per `window_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyMode {
    /// One budget for everything the delegator does.
    PerSubject,
    /// One budget per (delegator, action) pair.
    PerSubjectAction,
}

impl KeyMode {
    /// The key this mode produces for one request.
    #[must_use]
    pub fn key_of(&self, request: &ActionRequest) -> RateKey {
        match self {
            KeyMode::PerSubject => RateKey::per_subject(&request.delegator.id),
            KeyMode::PerSubjectAction => {
                RateKey::per_subject_action(&request.delegator.id, &request.action)
            }
        }
    }
}

/// A budget: `max_per_window` actions per `window_secs` seconds.
///
/// The numbers are policy, not derived constants; size them from the rate the
/// delegator is meant to sustain. [`from_throttle`](Self::from_throttle) is the
/// bridge from the arbiter's `max_rate_per_min`, and it is the *only* place
/// this module converts a per-minute figure, so a deployment that wants a
/// different window says so explicitly instead of inheriting an accident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatePolicy {
    /// Actions allowed inside one window.
    pub max_per_window: u32,
    /// How long the window stays open, in seconds.
    pub window_secs: u64,
}

impl RatePolicy {
    /// An explicit budget of `max_per_window` actions per `window_secs`.
    #[must_use]
    pub const fn new(max_per_window: u32, window_secs: u64) -> Self {
        Self {
            max_per_window,
            window_secs,
        }
    }

    /// The arbiter's `Throttle { max_rate_per_min }` folded into a 60-second
    /// window.
    ///
    /// Nothing but the window is changed, so the default L3 policy's 30/min
    /// arrives here as `30 per 60 s` -- and that 30, as `verdict.rs` records,
    /// has no derivation in the repository (basis to be confirmed with
    /// security review). `max_rate_per_min == 0` is carried through as
    /// `max_per_window == 0`, which the fixed-window rule below reads as
    /// "refuse every action", not as "unlimited": a zero budget is how an
    /// operator stops a delegator through policy data.
    #[must_use]
    pub const fn from_throttle(max_rate_per_min: u32) -> Self {
        Self {
            max_per_window: max_rate_per_min,
            window_secs: 60,
        }
    }

    /// The window as a `chrono` span.
    ///
    /// Saturating, so an absurd configuration lengthens the window rather than
    /// wrapping into a short one (or panicking); chrono's span is bounded by
    /// its milliseconds and anything past that is clamped to the maximum (same
    /// arithmetic as `LockoutPolicy::window`).
    #[must_use]
    pub fn window(&self) -> Duration {
        u64_to_i64(self.window_secs)
            .and_then(Duration::try_seconds)
            .unwrap_or(Duration::MAX)
    }
}

fn u64_to_i64(secs: u64) -> Option<i64> {
    i64::try_from(secs).ok()
}

/// Whole seconds from now until `until`, rounded up and floored at zero.
///
/// Used for `Retry-After` in [`RateDecision::Limited`]: a client told "0" would
/// retry immediately and the rounding-down would let it through a hair early,
/// so a partial second counts as a whole one. A `until` already in the past
/// (a clock that stepped forward) yields 0 rather than a negative.
fn seconds_until(now: DateTime<Utc>, until: DateTime<Utc>) -> u64 {
    let millis = (until - now).num_milliseconds();
    if millis <= 0 {
        return 0;
    }
    // `div_ceil` on a positive value; the cast is exact for anything a window
    // can produce (millis is already an i64).
    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    let secs = (millis as u64).div_ceil(1000);
    secs
}

/// Whether one action fits the budget right now.
///
/// There is no "unknown key" state, matching
/// [`LockStatus`](crate::service::login::pipeline::LockStatus): a key with no
/// bucket and one whose window has elapsed both answer
/// [`Allowed`](Self::Allowed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDecision {
    /// The action fits; `remaining` slots are left in the current window
    /// *after* this one, so the last permitted action reports `0`.
    Allowed {
        /// Slots still available in this window, after this action.
        remaining: u32,
    },
    /// The action does not fit; it must be refused (HTTP 429-shaped).
    Limited {
        /// Whole seconds until the window reopens, rounded up.
        retry_after_secs: u64,
    },
}

impl RateDecision {
    /// Whether the action may proceed.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(self, RateDecision::Allowed { .. })
    }
}

/// Rate-limit state, behind a trait so a deployment can share it across
/// replicas.
///
/// # Contract an implementation must honour
///
/// 1. **`take` is one atomic step.** A count that already reached
///    `policy.max_per_window` in its window yields
///    [`Limited`](RateDecision::Limited) and counts nothing; otherwise the
///    count is advanced by one and [`Allowed`](RateDecision::Allowed) is
///    returned. Reading the count and then writing it in two statements is not
///    atomic: two concurrent callers would both see one free slot and both take
///    it -- a read-then-write in two statements is the concurrency hole this
///    contract exists to close.
/// 2. **The action that reaches the limit still runs.** With
///    `max_per_window = 5`, the fifth `take` in a window is `Allowed` (with
///    `remaining: 0`) and the sixth is `Limited`. The last permitted action's
///    slot was free when it was taken, so it is not refused after the fact.
///    This **boundary** is the one
///    [`LockoutStore::reserve`](crate::service::login::pipeline::LockoutStore::reserve)
///    uses (the attempt that reaches `max_attempts` is checked, the next one is
///    not), so both counters refuse "one past the budget" rather than "on it".
///    The boundary, the atomic single-step `take` and the caller-supplied
///    clock are all shared; see point 3 for how the window *resets*
///    differently, and why.
///    `max_per_window == 0` refuses every action (not just the first): the
///    count starts at 0 and `0 >= 0` refuses before any increment.
/// 3. **The window is fixed, not sliding, and resets in one step.** It opens
///    at the first counted action and is replaced by a fresh window once
///    `window_secs` have *elapsed past* it (strictly: the action exactly at
///    `window_start + window_secs` is still counted against the old window).
///    Fixed is chosen over sliding on purpose: the state per key is one
///    counter and one timestamp, a table-backed backend needs no
///    row-per-action ledger, and a restart cannot resurrect the action history
///    a sliding log would need. The price is the classic fixed window
///    sawtooth -- up to `2 x max_per_window` actions can land in a short span
///    across a boundary -- which this module accepts and documents rather than
///    hiding. Sliding the window is a backend's prerogative, but the contract
///    still requires the boundary in point 2 -- a sliding backend must show
///    that the action which reaches `max_per_window` is still permitted -- and
///    the atomicity in point 1. The `2 x max_per_window` bound above is a
///    property of the fixed window alone; it does not carry over to a sliding
///    backend.
///
///    **Reset differs from `LockoutStore` on purpose, and only here.** The
///    lockout resets in two steps: a key that hit `max_attempts` stays blocked
///    for `window_secs + lockout_secs`, so a burst is followed by a quiet
///    observation period even after the counting window has passed. A rate
///    limit has no such second phase -- speed is a *continuous* property, so
///    the budget is full again the moment the window is. Carrying a lockout
///    tail would keep refusing the action that first went over for the whole
///    of `window_secs + lockout_secs`, which is not what "30 per minute"
///    says. The two therefore agree on the boundary (point 2) and differ on
///    reset -- by design, and only while `lockout_secs` is non-zero: with
///    `lockout_secs = 0` the lockout's own reset collapses to the same
///    `elapsed > window` test this module uses, so the two coincide.
/// 4. **The caller's clock decides.** Every method takes `now`; the store reads
///    no clock of its own, so a test drives a window without sleeping and a
///    replica compares against the same instant the host used for the rest of
///    the request. Timestamps are wall-clock, because a value persisted in a
///    table and compared across replicas can only be a timestamp: a clock that
///    steps backwards lengthens a window (never shortens it), and one that
///    jumps forward ends it early.
/// 5. **A `Limited` decision counts nothing.** A refused action must not
///    consume the next window's budget.
///
/// # Errors
///
/// Storage failures, as whatever the backend produced. Callers treat every
/// `Err` as fail-closed ([`ThrottleEnforcer`] denies the action), so an
/// implementation must not report "unreachable" as
/// [`Allowed`](RateDecision::Allowed).
#[async_trait]
pub trait RateLimitStore: Send + Sync {
    /// Take one slot for `key` at `now` under `policy`. One atomic step.
    async fn take(
        &self,
        key: &RateKey,
        policy: &RatePolicy,
        now: DateTime<Utc>,
    ) -> Result<RateDecision>;
}

struct RateEntry {
    /// Actions counted in the window that opened at `window_start`.
    count: u32,
    window_start: DateTime<Utc>,
}

/// Process-local [`RateLimitStore`]: the reference implementation.
///
/// **Clock.** The store reads no clock: every call decides by the `now` the
/// caller passes, so nothing here sleeps and a test moves time by moving its
/// own instant (contrast the arbiter, which stamps `Utc::now()` itself).
///
/// **Replica scope.** Share one instance through an `Arc` to let every
/// enforcer in one process count together; a deployment with more than one
/// replica needs a table-backed [`RateLimitStore`], otherwise each replica
/// hands out the full budget and a restart clears every window.
///
/// **Bound.** At most [`DEFAULT_CAP`] keys are tracked, with the
/// prune-then-insert policy described there.
#[derive(Clone)]
pub struct InMemoryRateLimitStore {
    entries: Arc<RwLock<HashMap<String, RateEntry>>>,
    cap: usize,
}

impl Default for InMemoryRateLimitStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryRateLimitStore {
    /// An empty store with the default capacity cap ([`DEFAULT_CAP`]).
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
    pub async fn len(&self) -> usize {
        self.entries.read().await.len()
    }

    /// Whether no key is tracked (tests / metrics).
    pub async fn is_empty(&self) -> bool {
        self.entries.read().await.is_empty()
    }

    /// The fixed window, under one write lock so concurrent callers are decided
    /// against one count.
    async fn take_inner(
        &self,
        key: &RateKey,
        policy: &RatePolicy,
        now: DateTime<Utc>,
    ) -> RateDecision {
        let window = policy.window();
        let mut entries = self.entries.write().await;

        // Memory hygiene only: at the cap, shed buckets whose whole window has
        // elapsed, then insert regardless (see `DEFAULT_CAP`).
        if entries.len() >= self.cap {
            entries.retain(|_, entry| now.signed_duration_since(entry.window_start) <= window);
        }

        let entry = entries.entry(key.as_str().to_owned()).or_insert(RateEntry {
            count: 0,
            window_start: now,
        });

        // The window is fixed: it opens on the first counted action and is
        // `reset in one step` once it has passed. A clock that stepped
        // backwards keeps the old window (elapsed is negative, so it is not
        // past).
        //
        // This is a one-step reset, unlike `LockoutStore`'s two-step one: a
        // lockout keeps a blocked key quiet for `window_secs + lockout_secs`,
        // whereas a rate limit has no observation phase and is full again as
        // soon as the window is. The *boundary* is the same (the action that
        // reaches the budget runs, the next is refused); see the trait's
        // contract, point 3.
        if now.signed_duration_since(entry.window_start) > window {
            entry.count = 0;
            entry.window_start = now;
        }

        if entry.count >= policy.max_per_window {
            let until = entry.window_start + window;
            return RateDecision::Limited {
                retry_after_secs: seconds_until(now, until),
            };
        }

        entry.count += 1;
        RateDecision::Allowed {
            remaining: policy.max_per_window - entry.count,
        }
    }
}

#[async_trait]
impl RateLimitStore for InMemoryRateLimitStore {
    async fn take(
        &self,
        key: &RateKey,
        policy: &RatePolicy,
        now: DateTime<Utc>,
    ) -> Result<RateDecision> {
        Ok(self.take_inner(key, policy, now).await)
    }
}

/// What the enforcement point should do with one authorized action.
///
/// The three "refuse" answers are deliberately distinct values rather than one
/// `bool`: they have different causes and different operator handles, and the
/// caller must be able to tell a rate limit (wait and retry) from a broken
/// store (paging someone) from an inconsistent verdict (a bug in the arbiter or
/// a hand-built verdict). **Every variant except [`Permitted`](Self::Permitted)
/// is a refusal**; use [`is_permitted`](Self::is_permitted) rather than
/// matching on names.
///
/// [`is_permitted`](Self::is_permitted) is a whitelist (`matches!` on
/// `Permitted` only), so a variant added later is a refusal by default. The
/// `#[non_exhaustive]` attribute is *not* a substitute: it only forces a
/// downstream match to carry a `_` arm, and a `_` arm that means "run the
/// action" would wave every refusal through. Its only guarantee is that adding
/// a variant does not break a downstream build in a hard-to-diagnose way.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ThrottleOutcome {
    /// Run the action.
    Permitted {
        /// Slots left in the throttled window after this action. `None` when
        /// the verdict carried no throttle at all (L4, or an `Allow`
        /// strategy), because then no budget was charged and there is nothing
        /// to report.
        remaining: Option<u32>,
    },
    /// The verdict allowed the action but it is over speed: **do not run it**
    /// (HTTP 429-shaped). Waiting `retry_after_secs` and re-requesting is the
    /// client's recourse; the budget will be open again then.
    RateLimited {
        /// Whole seconds until the window reopens, rounded up.
        retry_after_secs: u64,
    },
    /// The verdict itself was a denial. Pass it on unchanged; no budget was
    /// charged, because a refused action should not eat the delegator's
    /// allowance.
    Denied,
    /// The rate-limit store failed, so the budget cannot be known: **refuse**.
    ///
    /// This is the same fail-closed direction the dynamic layer takes for
    /// evidence (absent or failing evidence may only raise risk, never lower
    /// it): an unknowable budget is treated as spent rather than as free.
    StoreUnavailable {
        /// The store's error, for the operator. Not a stable code.
        error: String,
    },
    /// The verdict said `allowed: true` but carried a mitigation that cannot
    /// legally accompany an allow (`Block` / `RequireConfirmation`). **Refuse**
    /// and treat it as a bug: the invariant "an allowed verdict carries only a
    /// `Throttle`" is what keeps a confirmation-gated decision from becoming
    /// plain access, and continuing here would honor a verdict that
    /// contradicts itself.
    Inconsistent,
}

impl ThrottleOutcome {
    /// Whether the action may run. `true` only for
    /// [`Permitted`](Self::Permitted).
    #[must_use]
    pub fn is_permitted(&self) -> bool {
        matches!(self, ThrottleOutcome::Permitted { .. })
    }

    /// Whether this is the "allowed but over speed" case, which a caller must
    /// answer with a rate-limit response (429) rather than a denial (403).
    #[must_use]
    pub fn is_rate_limited(&self) -> bool {
        matches!(self, ThrottleOutcome::RateLimited { .. })
    }
}

/// Executes the `Throttle` the arbiter attaches to an allowed verdict.
///
/// One call per action, after `authorize` and before running the action:
///
/// ```text
/// verdict = arbiter.authorize(&request).await
/// outcome = enforcer.enforce(&verdict, &request, Utc::now()).await
/// if outcome.is_permitted() { run } else { refuse }
/// ```
///
/// # Semantics (the security-relevant part)
///
/// Decision order, which later refactors must preserve:
/// 1. `verdict.allowed == false` -> [`Denied`](ThrottleOutcome::Denied), and
///    **no budget is charged**: a refused action did not happen, so spending
///    the delegator's allowance on it would let a caller drain a budget with
///    requests that were never going to run.
/// 2. `verdict.allowed == true` and `mitigation == Some(Throttle { .. })` -> the
///    store is asked. `Allowed` becomes
///    [`Permitted`](ThrottleOutcome::Permitted) with the `remaining` slots;
///    `Limited` becomes [`RateLimited`](ThrottleOutcome::RateLimited), which is
///    a **refusal** even though the verdict said allow.
/// 3. `verdict.allowed == true` with any other mitigation (`None`, or
///    `Some(Allow { .. })`) -> [`Permitted`](ThrottleOutcome::Permitted) with
///    `remaining: None` and **no budget charged**: an L4 verdict has no
///    throttle, and charging it against a budget the L3 verdicts use would let
///    a full-autonomy delegator's traffic exhaust a conditional delegator's
///    allowance.
/// 4. `verdict.allowed == true` with `Some(Block { .. })` or
///    `Some(RequireConfirmation)` -> [`Inconsistent`](ThrottleOutcome::Inconsistent)
///    and a **refusal**. The arbiter never builds this pair (see
///    `authorize`'s `mitigation` step), so reaching it means the verdict was
///    hand-built or a future change broke the invariant. Continuing would
///    honor an allow the mitigation says must not proceed -- for
///    `RequireConfirmation` specifically, that is exactly the silent upgrade to
///    plain access `Strategy` warns about -- so the only safe reading of a
///    self-contradicting verdict is to refuse.
/// 5. The store answers `Err` -> [`StoreUnavailable`](ThrottleOutcome::StoreUnavailable)
///    and a **refusal** (see that variant).
///
/// # Audit
///
/// With an [`AuditLogger`] installed, every outcome that is *not*
/// [`Permitted`](ThrottleOutcome::Permitted) is recorded as a denial through the
/// same sink the arbiter uses (`granted: false`, `subject_id` = the delegator,
/// `permission` = the action name, `endpoint` naming the throttle). Permitted
/// actions are not written again: the arbiter already logged the allow, and a
/// second entry per action would double the volume without adding a fact.
///
/// The audit write is best-effort in the same sense as the arbiter's -- logging
/// cannot change the decision, and a failing *audit* store is not a reason to
/// allow or deny.
///
/// # Wiring it in
///
/// An L3-only deployment passes the verdict through unchanged; a deployment
/// that wants the effective decision in one value can fold the two together
/// (see the example and `docs/en/guides/l3-throttle.md`). Keeping the
/// enforcer a separate decision, rather than something `authorize` does
/// inline, is deliberate: the arbiter is pure scoring and does not hold a
/// clock, a budget or a sink.
#[derive(Clone)]
pub struct ThrottleEnforcer {
    store: Shared<dyn RateLimitStore>,
    key_mode: KeyMode,
    audit: Option<Shared<AuditLogger>>,
}

impl ThrottleEnforcer {
    /// An enforcer over `store`, counting in `key_mode`.
    ///
    /// Wrap the store in an `Arc` and share it: an enforcer built per request
    /// gets a fresh, empty budget every time, which is no throttle at all. No
    /// audit sink is installed; see [`with_audit`](Self::with_audit).
    #[must_use]
    pub fn new(store: Arc<dyn RateLimitStore>, key_mode: KeyMode) -> Self {
        Self {
            store: Shared::from_arc_unsized(store),
            key_mode,
            audit: None,
        }
    }

    /// Installs the audit logger used for refusals, and returns the enforcer
    /// (builder form). Pass the same logger the arbiter writes to, so one
    /// subject's verdicts and throttles land in one history.
    #[must_use]
    pub fn with_audit(mut self, audit: AuditLogger) -> Self {
        self.audit = Some(Shared::new(audit));
        self
    }

    /// Which dimension this enforcer counts in.
    #[must_use]
    pub fn key_mode(&self) -> KeyMode {
        self.key_mode
    }

    /// Decides whether one authorized request may run; see the type docs for
    /// the decision order.
    ///
    /// `now` is the enforcement instant. It is the caller's clock -- the same
    /// discipline as [`RateLimitStore::take`] -- so the window arithmetic does
    /// not depend on how long `authorize` took, and an L3 request whose verdict
    /// was produced a moment earlier is still charged at the time it is
    /// executed.
    pub async fn enforce(
        &self,
        verdict: &AuthorizationVerdict,
        request: &ActionRequest,
        now: DateTime<Utc>,
    ) -> ThrottleOutcome {
        // 1. A denial stays a denial and costs nothing.
        if !verdict.allowed {
            return ThrottleOutcome::Denied;
        }

        let outcome = match &verdict.mitigation {
            // 2. The only mitigation an allowed verdict may carry.
            Some(Strategy::Throttle { max_rate_per_min }) => {
                let policy = RatePolicy::from_throttle(*max_rate_per_min);
                let key = self.key_mode.key_of(request);
                match self.store.take(&key, &policy, now).await {
                    Ok(RateDecision::Allowed { remaining }) => ThrottleOutcome::Permitted {
                        remaining: Some(remaining),
                    },
                    Ok(RateDecision::Limited { retry_after_secs }) => {
                        ThrottleOutcome::RateLimited { retry_after_secs }
                    }
                    Err(e) => ThrottleOutcome::StoreUnavailable {
                        error: e.to_string(),
                    },
                }
            }
            // 3. An allow with no throttle obligation (L4, or `Allow`).
            None | Some(Strategy::Allow { .. }) => ThrottleOutcome::Permitted { remaining: None },
            // 4. `allowed: true` with a mitigation that denies: self-contradicting.
            Some(Strategy::Block { .. } | Strategy::RequireConfirmation) => {
                ThrottleOutcome::Inconsistent
            }
        };

        self.log_refusal(&outcome, verdict, request).await;

        outcome
    }

    async fn log_refusal(
        &self,
        outcome: &ThrottleOutcome,
        verdict: &AuthorizationVerdict,
        request: &ActionRequest,
    ) {
        let Some(ref audit) = self.audit else {
            return;
        };
        let (kind, detail) = match outcome {
            ThrottleOutcome::Permitted { .. } => return,
            ThrottleOutcome::RateLimited { retry_after_secs } => {
                ("rate_limited", format!("retry_after={retry_after_secs}s"))
            }
            ThrottleOutcome::Denied => ("denied", "verdict denied".to_string()),
            ThrottleOutcome::StoreUnavailable { error } => {
                ("store_unavailable", format!("error={error}"))
            }
            ThrottleOutcome::Inconsistent => (
                "inconsistent",
                "allow carried a denying mitigation".to_string(),
            ),
        };

        let entry = AuditEntry {
            id: 0,
            subject_id: request.delegator.id.clone(),
            subject_type: format!("{:?}", request.delegator.delegator_type),
            permission: request.action.clone(),
            endpoint: format!("dynamic:throttle:{kind}:{detail}"),
            // A refusal is a denial as far as the audit rules are concerned:
            // `RapidDenials` and every operator query key on this field.
            granted: false,
            created_at: verdict.timestamp,
            // The seal is assigned by the sink that appends it (the in-memory
            // one leaves it `None`); a producer never invents a chain link.
            seal: None,
            verdict: Some(AuditVerdict {
                autonomy_level: format!("{}", verdict.autonomy_level),
                risk_score: verdict.risk_score,
                sub_scores: AuditSubScores {
                    delegator_weight: verdict.sub_scores.delegator_weight,
                    trust_penalty: verdict.sub_scores.trust_penalty,
                    sensitivity: verdict.sub_scores.sensitivity,
                    domain_mismatch: verdict.sub_scores.domain_mismatch,
                    anomaly: verdict.sub_scores.anomaly,
                },
                evidence: verdict.evidence.clone(),
                mitigation: verdict.mitigation.as_ref().map(|s| s.to_string()),
            }),
        };

        let alerts = audit.log(entry).await;
        if !alerts.is_empty() {
            tracing::debug!(target: "kirino::dynamic::throttle",
                alert_count = alerts.len(),
                kind = kind,
                "audit alerts fired for dynamic authorization throttle refusal"
            );
        }
    }
}

impl std::fmt::Debug for ThrottleEnforcer {
    /// Structure only (key mode, whether an audit sink is configured); never
    /// budget contents, matching `AuthorizationArbiter`'s `Debug`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThrottleEnforcer")
            .field("key_mode", &self.key_mode)
            .field("has_audit", &self.audit.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    use chrono::Duration;

    use super::*;
    use crate::rbac::{
        audit::{AuditFilter, InMemoryAuditSink},
        dynamic::{
            delegator::Delegator,
            metrics::ActionCategory,
            verdict::{AutonomyLevel, SubScores},
        },
    };

    /// One instant per test, moved by explicit offsets: the store reads no
    /// clock, so nothing here sleeps.
    fn t(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000, 0).expect("valid base instant")
            + Duration::seconds(secs)
    }

    fn sub_scores() -> SubScores {
        SubScores {
            delegator_weight: 0.05,
            trust_penalty: 0.2,
            sensitivity: 0.1,
            domain_mismatch: 0.0,
            anomaly: 0.1,
        }
    }

    /// An L3 verdict: allowed, carrying the throttle the arbiter attaches.
    fn throttled_verdict(max_rate_per_min: u32) -> AuthorizationVerdict {
        AuthorizationVerdict {
            allowed: true,
            autonomy_level: AutonomyLevel::L3Conditional,
            risk_score: 0.2,
            sub_scores: sub_scores(),
            evidence: vec!["risk=0.200 level=L3-Conditional".to_string()],
            mitigation: Some(Strategy::Throttle { max_rate_per_min }),
            timestamp: t(0),
        }
    }

    /// An L4 verdict: allowed with no mitigation at all.
    fn unthrottled_verdict() -> AuthorizationVerdict {
        AuthorizationVerdict {
            allowed: true,
            autonomy_level: AutonomyLevel::L4FullAutonomy,
            risk_score: 0.05,
            sub_scores: sub_scores(),
            evidence: vec!["risk=0.050 level=L4-FullAutonomy".to_string()],
            mitigation: None,
            timestamp: t(0),
        }
    }

    fn denied_verdict() -> AuthorizationVerdict {
        AuthorizationVerdict::denied(
            AutonomyLevel::L0Frozen,
            1.0,
            sub_scores(),
            "delegator is frozen (lockdown active)",
        )
    }

    fn request(action: &str) -> ActionRequest {
        ActionRequest::simple(
            Delegator::agent("agent-1", "#throttle"),
            action,
            ActionCategory::ReadOnly,
        )
    }

    fn enforcer(mode: KeyMode) -> ThrottleEnforcer {
        ThrottleEnforcer::new(Arc::new(InMemoryRateLimitStore::new()), mode)
    }

    /// A store whose every call fails, for the fail-closed test.
    struct FailingStore {
        calls: AtomicUsize,
    }

    impl FailingStore {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl RateLimitStore for FailingStore {
        async fn take(
            &self,
            _key: &RateKey,
            _policy: &RatePolicy,
            _now: DateTime<Utc>,
        ) -> Result<RateDecision> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(anyhow::anyhow!("rate limit store unreachable"))
        }
    }

    // ---- 1. A denial costs no budget -------------------------------------

    /// A denial must not touch the store **at all**, and the only way to see
    /// that is to give it a verdict the throttle branch would otherwise act on.
    ///
    /// `authorize` attaches the level's configured strategy to a *denied*
    /// verdict too, so `allowed: false` with `Some(Throttle { .. })` is the
    /// production shape -- an L3 delegator that was refused by something other
    /// than its level. Both denial shapes are exercised here, and both must
    /// leave the budget whole. (The earlier version of this test used only the
    /// `Block` shape, which never reaches the store on any path, so moving the
    /// early return below the `match` left it green.)
    #[tokio::test]
    async fn denied_verdicts_do_not_consume_the_budget() {
        let budget = 3u32;
        let req = request("file.read");

        // Shape 1: the production one -- a denial carrying a `Throttle`, which
        // is what `authorize` attaches when an L3 delegator is refused.
        let mut denied_with_throttle = denied_verdict();
        denied_with_throttle.mitigation = Some(Strategy::Throttle {
            max_rate_per_min: budget,
        });
        // Shape 2: a denial carrying the `Block` the lockdown path uses.
        let denied_with_block = denied_verdict();
        assert!(
            matches!(denied_with_block.mitigation, Some(Strategy::Block { .. })),
            "the second denial shape is the Block one"
        );

        // Leg 1 -- the report. Whatever a denial costs, it reports `Denied`,
        // and it does so on both shapes.
        let reporter = enforcer(KeyMode::PerSubject);
        for i in 0..10 {
            assert_eq!(
                reporter.enforce(&denied_with_throttle, &req, t(i)).await,
                ThrottleOutcome::Denied,
                "a throttled-shape denial is still reported as a denial"
            );
            assert_eq!(
                reporter.enforce(&denied_with_block, &req, t(i)).await,
                ThrottleOutcome::Denied,
                "a block-shape denial is still reported as a denial"
            );
        }

        // Leg 2 -- the budget. This is the leg that actually holds the
        // property, and it needs *one* denial followed immediately by a grant
        // in the same window: a single denial can move `remaining` by at most
        // one, so a full-budget assertion is sensitive to it, while an early
        // return moved below the `match` shows up as `remaining: 1` instead of
        // `2`. (A long prefix of denials would instead exhaust, roll, or
        // saturate the bucket and hide the delta -- which is how the first
        // version of this test missed it.)
        //
        // The budget the grant reports is the *same* `budget` the denial
        // carried, so the denial's own `Throttle` is what would be charged.
        let single = enforcer(KeyMode::PerSubject);
        assert_eq!(
            single.enforce(&denied_with_throttle, &req, t(0)).await,
            ThrottleOutcome::Denied,
            "one throttled-shape denial"
        );
        assert_eq!(
            single.enforce(&throttled_verdict(budget), &req, t(1)).await,
            ThrottleOutcome::Permitted {
                remaining: Some(budget - 1)
            },
            "one denial must not have spent a slot: the grant still sees a full budget"
        );
        assert_eq!(
            single.enforce(&throttled_verdict(budget), &req, t(2)).await,
            ThrottleOutcome::Permitted {
                remaining: Some(budget - 2)
            },
            "and the window really is the one the denial would have charged"
        );
    }

    // ---- 2. The throttle actually limits ---------------------------------

    #[tokio::test]
    async fn the_action_that_reaches_the_limit_runs_and_the_next_is_limited() {
        let enforcer = enforcer(KeyMode::PerSubject);
        let req = request("file.read");
        let verdict = throttled_verdict(5);

        for i in 0..4 {
            assert_eq!(
                enforcer.enforce(&verdict, &req, t(i)).await,
                ThrottleOutcome::Permitted {
                    remaining: Some(4 - i as u32)
                },
                "actions 1..=4 are inside the budget"
            );
        }
        assert_eq!(
            enforcer.enforce(&verdict, &req, t(4)).await,
            ThrottleOutcome::Permitted { remaining: Some(0) },
            "the action that reaches the limit still runs, with nothing left"
        );
        assert_eq!(
            enforcer.enforce(&verdict, &req, t(5)).await,
            ThrottleOutcome::RateLimited {
                retry_after_secs: 55
            },
            "the action after the limit is refused, with the window's end as Retry-After"
        );
        assert!(
            !enforcer.enforce(&verdict, &req, t(6)).await.is_permitted(),
            "a rate-limited action is not permitted"
        );
    }

    // ---- 3. An allow with no throttle costs no budget --------------------

    #[tokio::test]
    async fn an_allow_without_a_throttle_consumes_no_budget() {
        let enforcer = enforcer(KeyMode::PerSubject);
        let req = request("file.read");
        let l3 = throttled_verdict(2);

        // `mitigation: None` (an L4 verdict).
        let l4 = unthrottled_verdict();
        for i in 0..10 {
            assert_eq!(
                enforcer.enforce(&l4, &req, t(i)).await,
                ThrottleOutcome::Permitted { remaining: None },
                "an unthrottled allow reports no budget"
            );
        }

        // `mitigation: Some(Allow { .. })`, which the arbiter never attaches to
        // an allow but a hand-built verdict can.
        let mut explicit_allow = unthrottled_verdict();
        explicit_allow.mitigation = Some(Strategy::Allow { auto_approve: true });
        for i in 0..10 {
            assert_eq!(
                enforcer.enforce(&explicit_allow, &req, t(i)).await,
                ThrottleOutcome::Permitted { remaining: None },
                "an explicit Allow carries no budget either"
            );
        }

        // The full L3 budget survived both.
        assert_eq!(
            enforcer.enforce(&l3, &req, t(20)).await,
            ThrottleOutcome::Permitted { remaining: Some(1) },
            "unthrottled allows must not have touched the L3 budget"
        );
        assert_eq!(
            enforcer.enforce(&l3, &req, t(21)).await,
            ThrottleOutcome::Permitted { remaining: Some(0) }
        );
        // The L3 window opened at t(20), so it reopens 60 s later.
        assert_eq!(
            enforcer.enforce(&l3, &req, t(22)).await,
            ThrottleOutcome::RateLimited {
                retry_after_secs: 58
            },
            "the L3 budget was exactly 2"
        );
    }

    // ---- 4. `allowed: true` + a denying mitigation fails closed ----------

    #[tokio::test]
    async fn an_allow_carrying_block_or_require_confirmation_is_refused() {
        let enforcer = enforcer(KeyMode::PerSubject);
        let req = request("file.write");

        for mitigation in [
            Strategy::Block {
                reason: "contradictory".to_string(),
            },
            Strategy::RequireConfirmation,
        ] {
            let mut verdict = throttled_verdict(30);
            verdict.mitigation = Some(mitigation.clone());
            let outcome = enforcer.enforce(&verdict, &req, t(0)).await;
            assert_eq!(
                outcome,
                ThrottleOutcome::Inconsistent,
                "allowed + {mitigation} must not become plain access"
            );
            assert!(
                !outcome.is_permitted(),
                "an inconsistent verdict is a refusal, never a pass"
            );
        }
    }

    // ---- 5. A new window restores the budget -----------------------------

    #[tokio::test]
    async fn the_budget_returns_after_the_window() {
        let enforcer = enforcer(KeyMode::PerSubject);
        let req = request("file.read");
        let verdict = throttled_verdict(2);

        assert!(enforcer.enforce(&verdict, &req, t(0)).await.is_permitted());
        assert!(enforcer.enforce(&verdict, &req, t(1)).await.is_permitted());
        assert_eq!(
            enforcer.enforce(&verdict, &req, t(2)).await,
            ThrottleOutcome::RateLimited {
                retry_after_secs: 58
            }
        );

        // Exactly at the window's end the old window still applies (fixed
        // window, `>` not `>=`), so the action on the boundary is refused.
        assert_eq!(
            enforcer.enforce(&verdict, &req, t(60)).await,
            ThrottleOutcome::RateLimited {
                retry_after_secs: 0
            },
            "the boundary instant belongs to the old window"
        );

        // One second past it, a fresh window with the full budget.
        assert_eq!(
            enforcer.enforce(&verdict, &req, t(61)).await,
            ThrottleOutcome::Permitted { remaining: Some(1) },
            "a new window hands out the full budget again"
        );
        assert_eq!(
            enforcer.enforce(&verdict, &req, t(62)).await,
            ThrottleOutcome::Permitted { remaining: Some(0) }
        );
    }

    // ---- 6. The two key dimensions really differ -------------------------

    #[tokio::test]
    async fn per_subject_shares_one_budget_across_actions_while_per_action_does_not() {
        let verdict = throttled_verdict(2);
        let read = request("file.read");
        let write = request("file.write");

        // Per subject: spending the read budget closes writes too.
        let by_subject = enforcer(KeyMode::PerSubject);
        assert!(by_subject
            .enforce(&verdict, &read, t(0))
            .await
            .is_permitted());
        assert!(by_subject
            .enforce(&verdict, &read, t(1))
            .await
            .is_permitted());
        assert_eq!(
            by_subject.enforce(&verdict, &write, t(2)).await,
            ThrottleOutcome::RateLimited {
                retry_after_secs: 58
            },
            "one budget per subject: reads exhausted the writes too"
        );

        // Per subject + action: writes have their own budget.
        let by_action = enforcer(KeyMode::PerSubjectAction);
        assert!(by_action
            .enforce(&verdict, &read, t(0))
            .await
            .is_permitted());
        assert!(by_action
            .enforce(&verdict, &read, t(1))
            .await
            .is_permitted());
        assert_eq!(
            by_action.enforce(&verdict, &write, t(2)).await,
            ThrottleOutcome::Permitted { remaining: Some(1) },
            "per-action keys: an exhausted action does not touch another"
        );
        assert_eq!(
            by_action.enforce(&verdict, &read, t(2)).await,
            ThrottleOutcome::RateLimited {
                retry_after_secs: 58
            },
            "the read budget is still its own"
        );
    }

    // ---- 7. A store error fails closed -----------------------------------

    #[tokio::test]
    async fn a_store_error_refuses_the_action() {
        let store = Arc::new(FailingStore::new());
        let enforcer = ThrottleEnforcer::new(store.clone(), KeyMode::PerSubject);
        let outcome = enforcer
            .enforce(&throttled_verdict(30), &request("file.read"), t(0))
            .await;

        match &outcome {
            ThrottleOutcome::StoreUnavailable { error } => {
                assert!(
                    error.contains("unreachable"),
                    "the store's error text is carried for the operator: {error}"
                );
            }
            other => panic!("a store error must fail closed, got {other:?}"),
        }
        assert!(
            !outcome.is_permitted(),
            "an unknowable budget is not a pass"
        );
        assert_eq!(store.calls.load(Ordering::SeqCst), 1);
    }

    // ---- 8. Atomicity under concurrency ----------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_enforcements_hand_out_exactly_the_budget() {
        let enforcer = Arc::new(enforcer(KeyMode::PerSubject));
        let verdict = throttled_verdict(5);
        let req = request("file.read");
        let now = t(0);

        let mut handles = Vec::new();
        for _ in 0..64 {
            let enforcer = Arc::clone(&enforcer);
            let verdict = verdict.clone();
            let req = req.clone();
            handles.push(tokio::spawn(async move {
                enforcer.enforce(&verdict, &req, now).await.is_permitted()
            }));
        }

        let mut permitted = 0;
        for handle in handles {
            if handle.await.unwrap() {
                permitted += 1;
            }
        }
        assert_eq!(
            permitted, 5,
            "exactly the budget runs: a read-then-write would let more through"
        );
    }

    // ---- Supporting units ------------------------------------------------

    #[test]
    fn the_policy_folds_a_per_minute_rate_into_a_minute_window() {
        let policy = RatePolicy::from_throttle(30);
        assert_eq!(policy.max_per_window, 30);
        assert_eq!(policy.window_secs, 60);
        assert_eq!(policy.window(), Duration::seconds(60));
        assert_eq!(
            RatePolicy::new(1, u64::MAX).window(),
            Duration::MAX,
            "an absurd window saturates instead of wrapping"
        );
    }

    /// `max_rate_per_min: 0` is a permanent stop, not "one per window".
    ///
    /// The check that makes it so is `count >= max_per_window` *before* the
    /// increment, together with `count` starting at 0: a zero budget can never
    /// reach the increment, whatever instant the caller passes. Rewriting the
    /// refusal into a "let one through, then count" shape would hand out one
    /// action per window, so this walks the window boundaries rather than
    /// asserting the first call alone.
    #[tokio::test]
    async fn a_zero_budget_refuses_every_action_at_every_instant() {
        let enforcer = enforcer(KeyMode::PerSubject);
        let req = request("file.read");
        let verdict = throttled_verdict(0);

        assert_eq!(
            enforcer.enforce(&verdict, &req, t(0)).await,
            ThrottleOutcome::RateLimited {
                retry_after_secs: 60
            },
            "a zero budget is a stop, not an unlimited pass"
        );

        // Every window boundary, and every instant around it: the verdict must
        // never become `Permitted`, so the window never reopens. Only the shape
        // is asserted -- `retry_after_secs` legitimately counts down as `now`
        // advances, and at an exact boundary it is 0 while the window still
        // refuses.
        for instant in (0..=600).step_by(5).chain([59, 60, 61, 119, 120, 121]) {
            let outcome = enforcer.enforce(&verdict, &req, t(instant)).await;
            assert!(
                matches!(outcome, ThrottleOutcome::RateLimited { .. }),
                "a zero budget refuses at t={instant}s too, and the window never reopens: {outcome:?}"
            );
        }
    }

    #[test]
    fn keys_separate_the_two_dimensions() {
        assert_eq!(RateKey::per_subject("agent-1").as_str(), "agent-1");
        assert_eq!(
            RateKey::per_subject_action("agent-1", "file.read").as_str(),
            "agent-1|file.read"
        );
        assert_ne!(
            RateKey::per_subject_action("agent-1", "a"),
            RateKey::per_subject_action("agent-1", "b")
        );
        assert_ne!(
            RateKey::per_subject_action("agent-1", "a"),
            RateKey::per_subject("agent-1")
        );
        let req = request("file.read");
        assert_eq!(
            KeyMode::PerSubject.key_of(&req),
            RateKey::per_subject("agent-1")
        );
        assert_eq!(
            KeyMode::PerSubjectAction.key_of(&req),
            RateKey::per_subject_action("agent-1", "file.read")
        );
    }

    #[tokio::test]
    async fn a_limited_action_counts_nothing_in_the_next_window() {
        let store = InMemoryRateLimitStore::new();
        let key = RateKey::per_subject("agent-1");
        let policy = RatePolicy::new(1, 60);
        assert_eq!(
            store.take(&key, &policy, t(0)).await.unwrap(),
            RateDecision::Allowed { remaining: 0 }
        );
        for i in 1..10 {
            assert!(matches!(
                store.take(&key, &policy, t(i)).await.unwrap(),
                RateDecision::Limited { .. }
            ));
        }
        assert_eq!(
            store.take(&key, &policy, t(61)).await.unwrap(),
            RateDecision::Allowed { remaining: 0 },
            "refusals in the old window did not eat the new one"
        );
    }

    #[tokio::test]
    async fn the_store_honours_its_capacity_cap() {
        let store = InMemoryRateLimitStore::with_capacity(2);
        let policy = RatePolicy::new(1, 60);
        store
            .take(&RateKey::per_subject("a"), &policy, t(0))
            .await
            .unwrap();
        store
            .take(&RateKey::per_subject("b"), &policy, t(0))
            .await
            .unwrap();
        assert_eq!(store.len().await, 2);
        // At the cap with nothing elapsed the new key is still tracked (the
        // cap is memory hygiene, never a shortened limit).
        store
            .take(&RateKey::per_subject("c"), &policy, t(1))
            .await
            .unwrap();
        assert_eq!(store.len().await, 3, "prune-then-insert, not evict-live");
        // Once the windows have elapsed the old buckets are shed.
        store
            .take(&RateKey::per_subject("d"), &policy, t(10_000))
            .await
            .unwrap();
        assert_eq!(store.len().await, 1, "elapsed buckets are pruned");
        assert!(!store.is_empty().await);
    }

    /// The refusal is audited as a denial, and a permitted action is not
    /// written a second time.
    #[tokio::test]
    async fn a_rate_limited_refusal_is_audited_as_a_denial() {
        let logger = AuditLogger::new(InMemoryAuditSink::new());
        let enforcer =
            ThrottleEnforcer::new(Arc::new(InMemoryRateLimitStore::new()), KeyMode::PerSubject)
                .with_audit(logger.clone());

        let verdict = throttled_verdict(1);
        let req = request("file.read");
        assert!(enforcer.enforce(&verdict, &req, t(0)).await.is_permitted());
        assert!(!enforcer.enforce(&verdict, &req, t(1)).await.is_permitted());

        let denials = logger
            .query(&AuditFilter {
                granted: Some(false),
                ..AuditFilter::default()
            })
            .await;
        assert_eq!(denials.len(), 1, "one refusal, one entry");
        assert_eq!(denials[0].subject_id, "agent-1");
        assert_eq!(denials[0].permission, "file.read");
        assert!(
            denials[0]
                .endpoint
                .contains("dynamic:throttle:rate_limited"),
            "the endpoint names the throttle: {}",
            denials[0].endpoint
        );
        let all = logger.query(&AuditFilter::default()).await;
        assert_eq!(
            all.len(),
            1,
            "the permitted action is not audited again by the enforcer"
        );
    }
}
