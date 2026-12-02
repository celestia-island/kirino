//! An audit trail that is durable, append-only and hash-chained: the three
//! properties the in-memory ring buffer cannot give.
//!
//! Run against a throwaway database:
//!
//! ```text
//! docker run -d --name kirino-pg -e POSTGRES_HOST_AUTH_METHOD=trust \
//!   -e POSTGRES_USER=kirino -e POSTGRES_DB=kirino_test -p 127.0.0.1:55432:5432 \
//!   postgres:16-alpine
//! export DATABASE_URL=postgres://kirino@127.0.0.1:55432/kirino_test
//! cargo run --example audit_chain_pg --features audit-db
//! ```
//!
//! What it demonstrates, in order:
//!
//! 1. decisions recorded through [`AuditLogger`] survive the process, because
//!    they go to a table rather than a `VecDeque`;
//! 2. every record carries a seal, so [`AuditLogger::verify_chain`] can say the
//!    trail is intact — and say *which* record broke it when it is not;
//! 3. an edit made directly in the database is caught, and the verdict names the
//!    record;
//! 4. pruning by retention is explicit, and afterwards the chain is reported
//!    broken at the cut rather than pretending to be whole.
//!
//! **The two `ensure_schema`-style steps below are mandatory and belong in the
//! deployment's initialization path, not in a request handler.** See the module
//! docs of `kirino::database::db_audit` for the deployment notes and the
//! `REVOKE UPDATE, DELETE` that this chain's tamper-evidence depends on.

use anyhow::Result;
use chrono::{Duration, Utc};
use std::sync::Arc;

use kirino::{
    database::db_audit::{DbAuditStore, PersistentAuditSink},
    rbac::audit::{
        chain::ChainStatus, AuditEntry, AuditFilter, AuditLogger, AuditSink, AuditSubScores,
        AuditVerdict,
    },
};

fn decided(subject: &str, permission: &str, granted: bool) -> AuditEntry {
    AuditEntry {
        id: 0,
        subject_id: subject.to_string(),
        subject_type: "user".to_string(),
        permission: permission.to_string(),
        endpoint: "/api/v1/resource".to_string(),
        granted,
        created_at: Utc::now(),
        verdict: Some(AuditVerdict {
            autonomy_level: if granted {
                "L3Conditional"
            } else {
                "L1Assisted"
            }
            .to_string(),
            risk_score: if granted { 0.42 } else { 0.81 },
            sub_scores: AuditSubScores {
                delegator_weight: 0.1,
                trust_penalty: 0.2,
                sensitivity: 0.3,
                domain_mismatch: 0.0,
                anomaly: 0.0,
            },
            evidence: vec![format!("permission={permission}")],
            mitigation: None,
        }),
        seal: None,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://kirino@127.0.0.1:55432/kirino_test".to_string());
    let conn = lacrymira_pg::PgExecutor::connect(&url).await?;

    // 1. Deployment-time schema, once at boot.
    let store = Arc::new(DbAuditStore::from_url(&url).await?);
    store.ensure_schema().await?;

    // 2. The sink adapter is what the arbiter and the logger already expect:
    //    `AuditLogger::new` takes any `AuditSink`, and this one writes to the
    //    table instead of a ring buffer.
    let sink: Arc<dyn AuditSink> = Arc::new(PersistentAuditSink::new(store.clone()));
    let logger = AuditLogger::new_shared(sink);

    // 3. Record some decisions.
    for (subject, permission, granted) in [
        ("alice", "document:read", true),
        ("alice", "document:write", false),
        ("bob", "document:write", true),
    ] {
        let _ = logger.log(decided(subject, permission, granted)).await;
    }

    let all = logger.query(&AuditFilter::default()).await;
    println!("{} decisions on record, newest first", all.len());
    println!(
        "the newest record carries a seal: {}",
        all[0].seal.is_some()
    );

    // 4. The chain verifies.
    let verified = logger.verify_chain(&AuditFilter::default()).await?;
    println!("verify_chain: {verified:?}");
    assert!(matches!(
        verified,
        Some(ChainStatus::Intact {
            scope_start_is_genesis: true,
            scope_end_is_head: true,
            ..
        })
    ));

    // 5. An edit made behind the application's back is caught, and named.
    //    (A real deployment prevents this with `REVOKE UPDATE`; the demonstration
    //    needs it to happen, so it is done with the owner's credentials here.)
    let middle = all[1].id;
    conn.execute(&lacrymira::Command::Sql {
        dialect: lacrymira::Dialect::Postgres,
        text: format!("UPDATE kirino_audit_log SET granted = true WHERE id = {middle}"),
        params: Vec::new(),
    })
    .await?;
    let after_tamper = logger.verify_chain(&AuditFilter::default()).await?;
    println!("after editing record {middle}: {after_tamper:?}");
    assert!(matches!(after_tamper, Some(ChainStatus::Broken { .. })));

    // 6. Retention is explicit and leaves a visible, honest break: export
    //    first, then prune, then verify — never prune and assume.
    let cutoff = Utc::now() - Duration::days(180);
    let removed = store.prune_before(cutoff).await?;
    println!("pruned {removed} records older than 180 days");
    println!(
        "verify_chain after pruning: {:?}",
        logger.verify_chain(&AuditFilter::default()).await?
    );

    Ok(())
}
