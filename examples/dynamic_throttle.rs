//! The L3 `Throttle` strategy, actually executed.
//!
//! An L3 verdict from `AuthorizationArbiter::authorize` is an allow that
//! carries `Strategy::Throttle { max_rate_per_min: 30 }`. The arbiter does not
//! rate-limit -- that is documented, not accidental -- so a host that reads
//! only `allowed` and ignores `mitigation` runs an L3 delegator at unlimited
//! speed and the number is decoration. This example puts the number to work:
//!
//! - one `InMemoryRateLimitStore` shared through an `Arc`,
//! - one `ThrottleEnforcer` over it,
//! - and a single `enforce` call per action, whose answer is the real decision.
//!
//! Run it with:
//!
//! ```bash
//! cargo run --example dynamic_throttle --features rbac-dynamic
//! ```
//!
//! Nothing here sleeps: `enforce` takes the instant as an argument, so the
//! example walks a clock forward by hand to show the window opening again.

use std::sync::Arc;

use chrono::{DateTime, Duration};

use kirino::rbac::{
    audit::{AuditFilter, AuditLogger, InMemoryAuditSink},
    dynamic::{
        arbiter::AuthorizationArbiter,
        delegator::Delegator,
        metrics::{ActionCategory, ActionRequest},
        policy::default_dynamic_policy,
        throttle::{InMemoryRateLimitStore, KeyMode, ThrottleEnforcer, ThrottleOutcome},
        trust::{InMemoryTrustScoreStore, TrustScore, TrustScoreStore},
        verdict::{AutonomyLevel, Strategy},
    },
};

/// The three lines a host actually writes: build the enforcer once, call it
/// per action, and refuse anything that is not permitted.
#[tokio::main(flavor = "current_thread")]
async fn main() {
    // One audit logger for the whole dynamic layer: verdicts and throttle
    // refusals land in one history, so an investigator sees the allow and the
    // refusal that followed it.
    let audit = AuditLogger::new(InMemoryAuditSink::new());

    let trust_store = InMemoryTrustScoreStore::new();
    // Effective trust 0.36 of at most 0.99: enough for L3, well short of L4.
    let mut trust = TrustScore::new(0.4);
    trust.confidence = 0.9;
    trust.evidence_count = 200;
    trust_store.set("agent-1", trust).await.unwrap();

    let arbiter =
        AuthorizationArbiter::new(trust_store, default_dynamic_policy()).with_audit(audit.clone());

    // 30/min is the arbiter's L3 default; lowered here only so the example
    // prints a whole window of outcomes in a handful of lines.
    let mut policy = default_dynamic_policy();
    policy.level_strategies.insert(
        AutonomyLevel::L3Conditional,
        Strategy::Throttle {
            max_rate_per_min: 3,
        },
    );
    arbiter.set_policy(policy).await.unwrap();

    // The store must outlive the request: a per-request store is a fresh
    // budget every time, i.e. no throttle at all.
    let store = Arc::new(InMemoryRateLimitStore::new());
    let enforcer = ThrottleEnforcer::new(store, KeyMode::PerSubject).with_audit(audit.clone());

    let request = ActionRequest::simple(
        Delegator::agent("agent-1", "#demo"),
        "file.read",
        ActionCategory::ReadOnly,
    );

    let start = DateTime::from_timestamp(1_700_000_000, 0).expect("valid base instant");
    for window in 0..2 {
        for n in 1..=5 {
            // The second window opens one second past the first one's end.
            let now = start + Duration::seconds(window * 61 + n);
            let verdict = arbiter.authorize(&request).await;
            let outcome = enforcer.enforce(&verdict, &request, now).await;
            println!(
                "window {window} action {n}: level={} -> {}",
                verdict.autonomy_level,
                describe(&outcome)
            );
        }
    }

    let refusals = audit
        .query(&AuditFilter {
            granted: Some(false),
            ..AuditFilter::default()
        })
        .await;
    println!("\n{} throttle refusal(s) audited:", refusals.len());
    for entry in &refusals {
        println!(
            "  subject={} permission={} endpoint={}",
            entry.subject_id, entry.permission, entry.endpoint
        );
    }
}

/// Asks the predicates instead of matching: `is_permitted()` is a whitelist (it
/// is `true` only for `Permitted`), so a refusal variant added later stays a
/// refusal. A `match` with a `_` arm that meant "success" would not — which is
/// the trap `#[non_exhaustive]` does *not* close.
fn describe(outcome: &ThrottleOutcome) -> String {
    if let ThrottleOutcome::Permitted { remaining } = outcome {
        format!("run (remaining={remaining:?})")
    } else if outcome.is_rate_limited() {
        format!("refuse, 429-shaped ({outcome:?})")
    } else {
        format!("refuse ({outcome:?})")
    }
}
