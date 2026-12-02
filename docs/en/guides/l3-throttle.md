# Executing the L3 Throttle

Dynamic authorization produces a verdict, not an effect. An L3 verdict is an
allow that carries a rate limit the arbiter deliberately does **not** enforce:

```
AuthorizationVerdict { allowed: true, autonomy_level: L3-Conditional,
                       mitigation: Some(Throttle { max_rate_per_min: 30 }) }
```

`ThrottleEnforcer` is the enforcement step. Without it, `max_rate_per_min` is
decoration.

## What the L3 verdict means

| Field | L3 | L4 |
| --- | --- | --- |
| `allowed` | `true` | `true` |
| `mitigation` | `Some(Throttle { max_rate_per_min: 30 })` | `None` |

`allowed` is the only decision field, and L3 sets it. The throttle is an
obligation attached to that allow, which is why ignoring it cannot be detected
downstream — the verdict already said yes.

**The default 30/min has no derivation recorded in the repository.** This is
`verdict.rs`'s own wording, and it has been carried through unchanged: the
number is policy data, it is neither validated nor bounded by the arbiter, and
someone with the security brief must confirm it against the delegators a
deployment actually runs. `RatePolicy::from_throttle` folds it into a 60-second
window and changes nothing else — it does not invent a second number and does
not make the first one right.

## Wire it in

```rust,no_run
use std::sync::Arc;

use chrono::Utc;

use kirino::rbac::dynamic::{
    arbiter::AuthorizationArbiter,
    metrics::ActionRequest,
    policy::default_dynamic_policy,
    throttle::{InMemoryRateLimitStore, KeyMode, ThrottleEnforcer},
    trust::InMemoryTrustScoreStore,
};

# async fn guard(arbiter: &AuthorizationArbiter, request: &ActionRequest) -> bool {
// Once per process, not per request: a per-request store is a fresh budget
// every time, which is no throttle at all.
let store = Arc::new(InMemoryRateLimitStore::new());
let enforcer = ThrottleEnforcer::new(store, KeyMode::PerSubject);

let verdict = arbiter.authorize(request).await;
let outcome = enforcer.enforce(&verdict, request, Utc::now()).await;

if outcome.is_permitted() {
    // run the action
    true
} else {
    // refuse it: 429 when outcome.is_rate_limited(), 403 otherwise
    false
}
# }
```

Pass the same `AuditLogger` to both `.with_audit(..)` calls so one subject's
verdicts and refusals land in one history. `examples/dynamic_throttle.rs` is the
runnable version (`cargo run --example dynamic_throttle --features rbac-dynamic`).

## The decision order

`ThrottleEnforcer::enforce` is the whole security surface; the order is not
incidental.

| Verdict | Outcome | Budget charged |
| --- | --- | --- |
| `allowed: false` | `Denied` | no |
| `allowed: true` + `Throttle`, within budget | `Permitted { remaining }` | yes |
| `allowed: true` + `Throttle`, over budget | `RateLimited { retry_after_secs }` | no |
| `allowed: true` + `Allow` / `None` | `Permitted { remaining: None }` | no |
| `allowed: true` + `Block` / `RequireConfirmation` | `Inconsistent` | no |
| store returns `Err` | `StoreUnavailable` | no |

Three of those entries deserve a sentence each:

- **A denial costs nothing.** A refused action never ran, so charging it would
  let a caller drain a budget with requests that were going to be rejected
  anyway.
- **`Inconsistent` is a refusal.** The arbiter never builds an allow with a
  denying mitigation; reaching it means a hand-built verdict or a broken
  invariant. Continuing would honor an allow that says it must not proceed —
  for `RequireConfirmation`, exactly the silent upgrade to plain access that
  `Strategy` warns about.
- **`StoreUnavailable` is a refusal.** This matches the dynamic layer's rule
  that absent or failing evidence may only raise risk: an unknowable budget is
  treated as spent, not as free.

## "Allowed but over speed" is a refusal

`RateLimited` is not a warning. `is_permitted()` returns `false` for it, and
`is_rate_limited()` distinguishes it from the other refusals so the caller can
answer **429** (wait `retry_after_secs`, re-request) rather than **403**.

`is_permitted()` is a **whitelist**: it is `true` only for `Permitted { .. }`, so
a variant added later is a refusal unless someone deliberately changes that
predicate. Do not open-code the check as a blacklist of refusals.

`#[non_exhaustive]` is *not* a second line of defence. It only forces a
downstream match to carry a `_` arm — `match o { Permitted { .. } => 1, _ => 0 }`
compiles fine, and a `_` arm that means "success" silently runs every future
refusal. What the attribute buys is narrower and still worth having: adding a
variant cannot produce a hard-to-diagnose match error downstream. **Reading the
return value correctly is still the caller's job**, which is why the example uses
the predicates rather than matching.

## Window and boundary

The in-memory store is a **fixed** window: it opens on the first counted action
and closes once `window_secs` have passed. Fixed is chosen over sliding because
the state per key is one counter and one timestamp — a table-backed backend
needs no row-per-action ledger, and a restart cannot resurrect a history a
sliding log would require. The price is the classic sawtooth: up to
`2 x max_per_window` actions can fit across a boundary. That is accepted and
documented rather than hidden; a sliding window is a backend's prerogative, and
the trait contract only pins atomicity and the boundary below.

The **boundary** is the one `LockoutStore` uses: with `max_per_window = 5`, the
**fifth** action in a window runs (with `remaining: 0`) and the **sixth** is
refused. The action that reaches the limit took a slot that was free; refusing
it after the fact would be an off-by-one that also contradicts the login
lockout, which checks the fifth wrong password and refuses the sixth. The
action exactly at `window_start + window_secs` still belongs to the old window.

The **reset** is *not* the lockout's, on purpose. A lockout resets in two steps:
a key that reached its limit stays blocked for `window_secs + lockout_secs`, so
a burst is followed by a quiet observation period. A rate limit has no second
phase — speed is continuous, so the budget is whole again the moment the window
is. Copying the lockout tail would keep the action that went over refused for
the whole of `window_secs + lockout_secs`, which is not what "30 per minute"
says. So: boundary shared, reset different (and identical again when
`lockout_secs` is 0, where the lockout's own reset degenerates to this one).

`take` is one atomic step under a single write lock. Reading the count and
writing it back in two statements is the concurrency hole the trait contract
exists to close. The module's test hands 64 concurrent requests through a budget
of 5 and asserts exactly 5 get through; note what that does and does not prove —
it pins the *observable* budget, but because `enforce` reaches the store through
a single short `await`, the check-then-increment window is narrow enough that
splitting the critical section may still pass it. A backend that cannot make
`take` atomic must not rely on that test.

## Choosing the key dimension

`RateKey` has two constructors, and **which one a deployment uses is deployment
policy** — the enforcer takes a `KeyMode` at construction so a call site cannot
mix them and silently double a budget.

| `KeyMode` | Bucket | Bounds | Cost |
| --- | --- | --- | --- |
| `PerSubject` | delegator id | the delegator's total blast radius | a chatty read can starve a rare write |
| `PerSubjectAction` | delegator id + action | each action separately | total rate becomes `budget x distinct actions` |

`PerSubject` is the conservative default: an agent that has spent its 30 actions
on log reads also may not write a file. `PerSubjectAction` is for delegators
with a known, fixed action catalogue — it must not be used where a delegator can
invent action names, because every new name opens a fresh budget.

The subject is deliberately **not** normalized (unlike `LockKey`, whose accounts
arrive from the network in arbitrary casing): the delegator id is the same id the
arbiter used for the trust record and the anomaly detector, and folding it would
split one delegator's budget from its own trust. Hosts that mint delegator ids
from user input must keep `|` out of them, since it is the bucket separator.

## What it costs not to wire this in

Nothing. That is the point. `authorize` already said `allowed: true`, so an
unenforced throttle is not a visible bug — there is no error, no denial, no log
line, only an L3 delegator running as fast as it likes against a number that
reads like a control in every document that mentions it. The
"authorization granularity + rate control" item of the access-control and
intrusion-prevention controls is the row this turns from *stated* to *executed*.

## Production notes

- **`InMemoryRateLimitStore` is per process.** N replicas hand out N times the
  budget and a restart clears every window, exactly the problem
  [`Durable Login State`](./durable-login-state.md) describes for lockouts. A
  multi-replica deployment implements `RateLimitStore` over a table (the trait's
  contract lists what must hold) and shares it.
- **The clock is the caller's.** `take` and `enforce` both take `now`, so a
  window does not depend on how long `authorize` took, and a test drives one
  without sleeping. A clock that steps backwards lengthens a window; one that
  jumps forward ends it early. Pass wall clock, not `Instant`.
- **The cap is memory hygiene.** At `DEFAULT_CAP` (10k) the store sheds elapsed
  buckets and then inserts regardless, so a burst of distinct delegator ids can
  push it past the cap. It can never shorten an active limit; the failure mode is
  memory growth.
- **A zero budget is a stop.** `max_rate_per_min: 0` refuses every action; it is
  not read as "unlimited".
