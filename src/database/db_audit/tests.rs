//! PostgreSQL integration tests for [`DbAuditStore`] and
//! [`PersistentAuditSink`].
//!
//! `#[ignore]`d so the normal `cargo test` run needs no database — the same
//! convention as the `DbLockoutStore`, `DbSessionStore` and `DbTotpReplayGuard`
//! suites. Run them explicitly:
//!
//! ```text
//! export DATABASE_URL=postgres://kirino@127.0.0.1:55435/kirino_test
//! cargo test --lib --features audit-db -- --include-ignored db_audit
//! ```
//!
//! Isolation: every case appends to the one shared table, so a case that needs
//! "the whole table" must ask for it, not assume it. The chain is global and the
//! verifier walks it, so most cases therefore drive their own rows through
//! [`DbAuditStore::verify_chain`] with a `since` bound that excludes every other
//! case's rows. `pg_test_support::pg_guard` serialises the process against the
//! other database suites; it cannot serialise two test *processes*, and
//! `run_audit_suite` runs this suite single-threaded for exactly that reason.
//!
//! The tamper cases edit the table directly. That is the point: they simulate an
//! actor who does not go through this crate, and the assertion is that the
//! verifier notices. They restore nothing — the rows they damage are their own.

use chrono::Duration;
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use lacrymira::Value;

use crate::{
    database::{
        db_audit::{DbAuditStore, PersistentAuditSink, RetentionPolicy, AUDIT_TABLE},
        pg_test_support::{connect, pg_guard},
        raw,
    },
    rbac::{
        audit::{
            chain::ChainBreak, seal::GENESIS_PREV_HASH, AuditEntry, AuditFilter, AuditSink,
            AuditSubScores, AuditVerdict,
        },
        store::persistence::{AuditRow, PersistentAuditStore},
    },
};

/// One base instant per suite, moved by explicit offsets, so nothing sleeps.
fn t(secs: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("valid base instant")
        + Duration::seconds(secs)
}

fn unique_subject(tag: &str) -> String {
    format!("db-audit-{tag}-{}", uuid::Uuid::now_v7())
}

async fn store() -> DbAuditStore {
    let store = DbAuditStore::new(connect().await);
    store.ensure_schema().await.expect("ensure schema");
    store
}

fn verdict(permission: &str, risk: f64) -> serde_json::Value {
    serde_json::to_value(AuditVerdict {
        autonomy_level: if risk >= 0.6 {
            "L1Assisted"
        } else {
            "L3Conditional"
        }
        .to_string(),
        risk_score: risk,
        sub_scores: AuditSubScores {
            delegator_weight: 0.1,
            trust_penalty: 0.2,
            sensitivity: 0.3,
            domain_mismatch: 0.4,
            anomaly: 0.5,
        },
        evidence: vec![format!("permission={permission}")],
        mitigation: if risk >= 0.6 {
            Some("block".to_string())
        } else {
            None
        },
    })
    .expect("verdict json")
}

fn row(
    subject: &str,
    permission: &str,
    granted: bool,
    at: chrono::DateTime<chrono::Utc>,
) -> AuditRow {
    AuditRow {
        id: None,
        subject_id: subject.to_string(),
        subject_type: "user".to_string(),
        permission: permission.to_string(),
        endpoint: "/api/v1/test".to_string(),
        granted,
        created_at: at,
        verdict: Some(verdict(permission, if granted { 0.2 } else { 0.8 })),
        seal: None,
    }
}

fn entry(subject: &str, permission: &str, granted: bool) -> AuditEntry {
    AuditEntry {
        id: 0,
        subject_id: subject.to_string(),
        subject_type: "user".to_string(),
        permission: permission.to_string(),
        endpoint: "/api/v1/test".to_string(),
        granted,
        created_at: chrono::Utc::now(),
        verdict: serde_json::from_value(verdict(permission, 0.3)).expect("verdict"),
        seal: None,
    }
}

/// Session-level advisory lock the prune case takes so no other test binary
/// writes to the table between its setup and its assertion (spelled `kirino` +
/// `ap`).
const PRUNE_TEST_LOCK_KEY: i64 = 0x6b69_7269_6e6f_6170;

/// Takes the whole table for this case: a session-level advisory lock no other
/// test binary in this suite takes, plus a `DELETE` of every row. The lock is
/// what makes "the table holds only my rows" true between the delete and the
/// assertion.
async fn take_table(store: &DbAuditStore) {
    store
        .connection()
        .execute(&raw::sql(
            "SELECT pg_advisory_lock($1)::text AS locked",
            vec![Value::I64(PRUNE_TEST_LOCK_KEY)],
        ))
        .await
        .expect("session lock");
    raw_sql(store, format!("DELETE FROM {AUDIT_TABLE}")).await;
}

/// Releases what [`take_table`] took.
async fn release_table(store: &DbAuditStore) {
    let _ = store
        .connection()
        .execute(&raw::sql(
            "SELECT pg_advisory_unlock($1)::text AS unlocked",
            vec![Value::I64(PRUNE_TEST_LOCK_KEY)],
        ))
        .await;
}

/// A `subject`-filtered verification whose run has a predecessor: the caller
/// appended at least two rows, so the second one is not the chain's anchor.
///
/// This is the PG-side pin for `UnanchoredRun`. Without it the only evidence for
/// that verdict lived in `chain`'s in-memory tests, and a `DbAuditStore` that
/// silently treated a truncated prefix as intact would have gone unnoticed.
#[tokio::test]
#[ignore]
async fn db_audit_subject_filtered_run_reports_unanchored() {
    let _guard = pg_guard().await;
    let store = store().await;
    let subject = unique_subject("pg-unanchored");

    // Two rows for one subject: the `since` filter below starts at the second.
    store
        .append_entry(&row(&subject, "document:read", true, t(0)))
        .await
        .expect("first append");
    let second = store
        .append_entry_with_id(&row(&subject, "document:read", true, t(1)))
        .await
        .expect("second append");

    match store
        .verify_chain(&AuditFilter {
            subject_id: Some(subject.clone()),
            since: Some(t(1)),
            ..Default::default()
        })
        .await
        .expect("verify")
    {
        crate::rbac::audit::ChainStatus::Broken { at_id, reason } => {
            assert_eq!(
                at_id,
                u64::try_from(second).expect("id"),
                "the run starts at the second record, so that is where it is reported"
            );
            assert_eq!(
                reason,
                ChainBreak::UnanchoredRun,
                "a range that does not reach the genesis anchor must be reported, not \
                 called intact: from the range alone a `since` filter and a deleted \
                 prefix are indistinguishable"
            );
        }
        other => panic!(
            "a mid-chain range must report UnanchoredRun rather than verify as \
             Intact, got {other:?}"
        ),
    }
}

/// **The production path, end to end**: the arbiter records verdicts through the
/// sink, the records reach the database, and the resulting chain verifies — then
/// a single edited row breaks it.
///
/// Every other case in this file drives [`DbAuditStore`] / [`PersistentAuditSink`]
/// directly. This one starts where the decisions actually start —
/// [`AuthorizationArbiter::authorize`](crate::rbac::dynamic::arbiter::AuthorizationArbiter::authorize) —
/// so a mismatch between what the arbiter writes and what the verifier expects
/// (a field the arbiter leaves `None`, a timestamp it sets two ways) would fail
/// here rather than in production.
///
/// Gated on `rbac-dynamic` as well as `audit-db`: it names the arbiter, and
/// `audit-db` alone does not compile it into the crate. `--all-features` (the
/// gate this file runs under) has both.
#[cfg(feature = "rbac-dynamic")]
#[tokio::test]
#[ignore]
async fn db_audit_arbiter_to_sink_to_chain_is_intact_and_then_breaks() {
    use crate::rbac::dynamic::{
        arbiter::AuthorizationArbiter, delegator::Delegator, metrics::ActionCategory,
        metrics::ActionRequest, policy::default_dynamic_policy, trust::InMemoryTrustScoreStore,
    };

    let _guard = pg_guard().await;
    let store = Arc::new(store().await);
    let sink = Arc::new(PersistentAuditSink::new(store.clone()));
    take_table(&store).await;

    let logger = crate::rbac::audit::AuditLogger::new_shared(sink.clone());
    let arbiter =
        AuthorizationArbiter::new(InMemoryTrustScoreStore::new(), default_dynamic_policy())
            .with_audit(logger);

    for _ in 0..3 {
        let request = ActionRequest::simple(
            Delegator::human("e2e-user", "#e2e"),
            "e2e.action",
            ActionCategory::ReadOnly,
        );
        let _ = arbiter.authorize(&request).await;
    }

    assert_eq!(
        sink.succeeded(),
        3,
        "every authorized decision must have reached the store"
    );
    assert_eq!(
        sink.failures(),
        0,
        "a healthy store must not report append failures"
    );

    let chaining = sink.audit_chain_sink().expect("the persistent sink chains");
    match chaining
        .verify_chain(&AuditFilter::default())
        .await
        .expect("verify through the sink")
    {
        crate::rbac::audit::ChainStatus::Intact { checked, .. } => assert_eq!(
            checked, 3,
            "the three arbitration records must form one intact chain"
        ),
        other => panic!(
            "records written by the arbiter must verify, got {other:?} — the seal \
             covers whatever the arbiter puts in the entry, so a field it fills \
             differently from the verifier's rebuild would show up here"
        ),
    }

    // One edited row is enough.
    let victim = store
        .query_entries(None, None, Some(1), None)
        .await
        .expect("newest")
        .first()
        .and_then(|r| r.id)
        .expect("a stored row");
    let changed = raw_sql(
        &store,
        format!("UPDATE {AUDIT_TABLE} SET endpoint = '/tampered' WHERE id = {victim}"),
    )
    .await;
    assert_eq!(changed, 1, "the tamper must have landed on one row");

    match chaining
        .verify_chain(&AuditFilter::default())
        .await
        .expect("verify after tamper")
    {
        crate::rbac::audit::ChainStatus::Broken { at_id, reason } => {
            assert_eq!(at_id, u64::try_from(victim).expect("id"));
            assert_eq!(
                reason,
                ChainBreak::DigestMismatch,
                "an edited field must read as a digest mismatch"
            );
        }
        other => panic!("an edited row must break the chain, got {other:?}"),
    }

    release_table(&store).await;
}

/// **`PersistentAuditStore::append_entry_with_id`'s default must fail, not
/// invent an id.**
///
/// A backend written before the SPI grew that method inherits the default. If the
/// default returned some counter, a caller stamping the returned id onto its
/// entry would hold a local id that disagrees with the row it reads back on the
/// next request — and nothing would say so. So the pin is on the *direction* of
/// the default: an error, after the entry has actually been written.
///
/// No database: this exercises the trait's default, with a fake store that
/// counts its own appends.
#[tokio::test]
#[ignore]
async fn db_audit_default_append_entry_with_id_fails_instead_of_inventing_one() {
    use std::sync::atomic::{AtomicU64, Ordering};

    struct IdlessStore {
        appended: AtomicU64,
    }

    #[async_trait::async_trait]
    impl PersistentAuditStore for IdlessStore {
        async fn append_entry(&self, _row: &AuditRow) -> anyhow::Result<()> {
            self.appended.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn query_entries(
            &self,
            _subject_id: Option<&str>,
            _granted: Option<bool>,
            _limit: Option<usize>,
            _offset: Option<usize>,
        ) -> anyhow::Result<Vec<AuditRow>> {
            Ok(Vec::new())
        }
        async fn count_entries(
            &self,
            _subject_id: Option<&str>,
            _granted: Option<bool>,
        ) -> anyhow::Result<u64> {
            Ok(self.appended.load(Ordering::SeqCst))
        }
        // Deliberately does not override `append_entry_with_id`.
    }

    let idless = IdlessStore {
        appended: AtomicU64::new(0),
    };
    let result = idless
        .append_entry_with_id(&row("idless-subject", "document:read", true, t(0)))
        .await;

    match result {
        Ok(id) => panic!(
            "the default append_entry_with_id must not report an id it cannot \
             know; it returned Ok({id}) instead of an error"
        ),
        Err(error) => {
            assert!(
                error
                    .to_string()
                    .contains("cannot report the id it assigned"),
                "the error must say what is missing, got: {error}"
            );
        }
    }
    // The default is "append, then say you cannot report the id" — not "refuse
    // to append", which would silently drop the evidence.
    assert_eq!(
        idless.appended.load(Ordering::SeqCst),
        1,
        "the default must still have written the entry before failing"
    );

    // And a backend that *can* report an id is not affected.
    let db = store().await;
    take_table(&db).await;
    let id = db
        .append_entry_with_id(&row("idless-real", "document:read", true, t(0)))
        .await
        .expect("DbAuditStore reports its own id");
    assert!(id > 0, "BIGSERIAL hands out a real id");
    release_table(&db).await;
}

/// **`DbAuditStore::verify_chain` must report what it finds, not a constant.**
///
/// The store adds one thing to the pure verifier: the `scope_end_is_head` flag.
/// A version of this method that always returned some fixed status would pass
/// every test that only checks the happy path, so this pins both directions on
/// the same table — intact before the edit, broken after, with the edited record
/// named.
#[tokio::test]
#[ignore]
async fn db_audit_verify_chain_reports_broken_rather_than_a_constant() {
    let _guard = pg_guard().await;
    let store = store().await;
    let subject = unique_subject("verify-shape");
    take_table(&store).await;

    let mut ids = Vec::new();
    for i in 0..4 {
        ids.push(
            store
                .append_entry_with_id(&row(&subject, "document:read", true, t(i)))
                .await
                .expect("append"),
        );
    }

    // Before: the table is this case's, so the verdict is a whole-chain one.
    match store
        .verify_chain(&AuditFilter::default())
        .await
        .expect("verify")
    {
        crate::rbac::audit::ChainStatus::Intact {
            checked,
            scope_end_is_head,
            scope_start_is_genesis,
            ..
        } => {
            assert_eq!(checked, 4);
            assert!(scope_start_is_genesis);
            assert!(
                scope_end_is_head,
                "the newest record verified is the newest record stored"
            );
        }
        other => panic!("four untouched records must verify, got {other:?}"),
    }

    // After: a fixed-status implementation cannot answer this with `Intact`.
    let target = ids[1];
    assert_eq!(
        raw_sql(
            &store,
            format!("UPDATE {AUDIT_TABLE} SET permission = 'document:delete' WHERE id = {target}"),
        )
        .await,
        1
    );
    match store
        .verify_chain(&AuditFilter::default())
        .await
        .expect("verify")
    {
        crate::rbac::audit::ChainStatus::Broken { at_id, reason } => {
            assert_eq!(
                at_id,
                u64::try_from(target).expect("id"),
                "the edited record is the one named"
            );
            assert_eq!(reason, ChainBreak::DigestMismatch);
        }
        other => panic!(
            "an edited record must change the verdict; got {other:?}, which means \
             verify_chain is not reading the rows it was given"
        ),
    }

    release_table(&store).await;
}

/// Runs `sql` with no parameters, for the tamper cases.
async fn raw_sql(store: &DbAuditStore, sql: String) -> u64 {
    let reply = store
        .connection()
        .execute(&raw::sql(sql, Vec::new()))
        .await
        .expect("raw statement");
    raw::affected(&reply)
}

/// A filter selecting one case's rows: each case owns a unique subject, so this
/// is the run-selecting filter the verifier takes.
fn case_filter(subject: &str) -> AuditFilter {
    AuditFilter {
        subject_id: Some(subject.to_string()),
        ..Default::default()
    }
}

/// **(1) A freshly appended chain verifies intact.**
///
/// The first record of the *range* is what is asserted on, not the first record
/// of the table: other cases share the table, so `scope_start_is_genesis` is
/// only meaningful for the oldest row in it, which another case may own. What
/// matters here — and what the mutation evidence needs — is that a contiguous
/// run of appended records verifies, and that the last one is the head.
#[tokio::test]
#[ignore]
async fn db_audit_appended_records_verify_intact() {
    let _guard = pg_guard().await;
    let store = store().await;
    let subject = unique_subject("intact");

    // An `Intact` verdict is a statement about a whole chain, so this case takes
    // the whole table (under a session-level lock, so no other test binary writes
    // while it runs). A subject-filtered range always starts mid-chain and is
    // reported as `UnanchoredRun` instead - see
    // `db_audit_a_subject_filtered_run_is_reported_as_unanchored`.
    take_table(&store).await;

    for i in 0..10 {
        store
            .append_entry(&row(&subject, "document:read", true, t(i)))
            .await
            .expect("append");
    }

    let status = store
        .verify_chain(&AuditFilter::default())
        .await
        .expect("verify");
    match status {
        crate::rbac::audit::ChainStatus::Intact {
            checked,
            unsealed_before,
            unsealed_after,
            scope_end_is_head,
            ..
        } => {
            assert_eq!(
                checked, 10,
                "every appended record must be sealed and checked"
            );
            assert_eq!(unsealed_before, 0);
            assert_eq!(unsealed_after, 0);
            assert!(
                scope_end_is_head,
                "the run must reach the head: nothing newer was appended by this case"
            );
            assert_eq!(checked, 10, "the table holds exactly this case's ten rows");
        }
        other => panic!("ten appended records must verify intact, got {other:?}"),
    }
    release_table(&store).await;
}

/// A subject-filtered range starts mid-chain, and that is reported, not papered
/// over: from the range alone a `since`/`subject_id` filter and a deleted prefix
/// look identical.
#[tokio::test]
#[ignore]
async fn db_audit_a_subject_filtered_run_is_reported_as_unanchored() {
    let _guard = pg_guard().await;
    let store = store().await;
    let subject = unique_subject("unanchored");
    take_table(&store).await;

    // The first row of the table is the anchor; the two after it are not, so a
    // run that starts at the second one has an unverified predecessor.
    let first = store
        .append_entry_with_id(&row(&subject, "document:read", true, t(0)))
        .await
        .expect("append");
    let second = store
        .append_entry_with_id(&row(&subject, "document:read", true, t(1)))
        .await
        .expect("append");
    store
        .append_entry(&row(&subject, "document:read", true, t(2)))
        .await
        .expect("append");

    match store
        .verify_chain(&AuditFilter {
            since: Some(t(1)),
            ..Default::default()
        })
        .await
        .expect("verify")
    {
        crate::rbac::audit::ChainStatus::Broken { at_id, reason } => {
            assert_eq!(
                at_id,
                u64::try_from(second).expect("id"),
                "the break is reported at the first record of the run (the anchor \
                 is id {first})"
            );
            assert_eq!(
                reason,
                ChainBreak::UnanchoredRun,
                "a subject-filtered run has an unverified predecessor"
            );
        }
        other => panic!(
            "a filtered run must be reported as unanchored rather than intact, got {other:?}"
        ),
    }
}

/// The first row \*\*this case\*\* appends is anchored at the genesis digest when the
/// table is empty, and points at the existing head when it is not.
///
/// Written this way because the suite shares one table and the chain is global:
/// "exactly one genesis row in the table" is a property of the *database*, not of
/// this case, and asserting it made the case depend on run order (it failed on
/// the second run, once another case had pruned away the row that carried the
/// pointer). The property that holds whatever else is in the table is the one
/// below: `prev_hash` is the genesis constant exactly when nothing precedes it.
#[tokio::test]
#[ignore]
async fn db_audit_a_first_record_is_anchored_to_the_genesis_digest() {
    let _guard = pg_guard().await;
    let store = store().await;
    let subject = unique_subject("genesis");
    take_table(&store).await;

    let head_before = {
        let reply = store
            .connection()
            .execute(&raw::sql(
                format!("SELECT entry_hash FROM {AUDIT_TABLE} ORDER BY id DESC LIMIT 1"),
                Vec::new(),
            ))
            .await
            .expect("head");
        raw::first_row(&reply).map(|(columns, cells)| {
            match raw::cell(columns, cells, "entry_hash").expect("entry_hash") {
                Value::Bytes(bytes) => bytes.clone(),
                other => panic!("expected BYTEA, got {other:?}"),
            }
        })
    };

    let id = store
        .append_entry_with_id(&row(&subject, "document:read", true, t(0)))
        .await
        .expect("append");

    let reply = store
        .connection()
        .execute(&raw::sql(
            format!("SELECT prev_hash, entry_hash FROM {AUDIT_TABLE} WHERE id = $1"),
            vec![Value::I64(id)],
        ))
        .await
        .expect("read back");
    let Some((columns, cells)) = raw::first_row(&reply) else {
        panic!("the appended row must be readable");
    };
    let Value::Bytes(prev) = raw::cell(columns, cells, "prev_hash").expect("prev") else {
        panic!("prev_hash must be BYTEA");
    };
    let Value::Bytes(own) = raw::cell(columns, cells, "entry_hash").expect("own") else {
        panic!("entry_hash must be BYTEA");
    };

    match head_before {
        None => assert_eq!(
            prev.as_slice(),
            GENESIS_PREV_HASH,
            "the first record of an empty table is anchored at the genesis digest"
        ),
        Some(head) => {
            assert_eq!(
                prev, &head,
                "a record appended to a non-empty table links to the existing head"
            );
            assert_ne!(
                prev.as_slice(),
                GENESIS_PREV_HASH,
                "only the very first record carries the genesis pointer"
            );
        }
    }
    assert_eq!(own.len(), 32, "an entry hash is a 32-byte digest");

    // The table was empty before the append, so the one record is the chain.
    match store
        .verify_chain(&AuditFilter::default())
        .await
        .expect("verify")
    {
        crate::rbac::audit::ChainStatus::Intact {
            checked,
            scope_end_is_head,
            scope_start_is_genesis,
            ..
        } => {
            assert_eq!(checked, 1);
            assert!(scope_end_is_head);
            assert!(
                scope_start_is_genesis,
                "the table's only record is the anchor"
            );
        }
        other => panic!("a single appended record must verify, got {other:?}"),
    }
    release_table(&store).await;
}

/// **(2) An edit to a record's content is detected, and named.**
#[tokio::test]
#[ignore]
async fn db_audit_editing_a_record_is_detected_at_that_record() {
    let _guard = pg_guard().await;
    let store = store().await;
    let subject = unique_subject("tamper");

    let mut ids = Vec::new();
    for i in 0..5 {
        ids.push(
            store
                .append_entry_with_id(&row(&subject, "document:read", true, t(i)))
                .await
                .expect("append"),
        );
    }
    let target = ids[2];

    // Edit a content column behind the application's back.
    let changed = raw_sql(
        &store,
        format!("UPDATE {AUDIT_TABLE} SET permission = 'document:write' WHERE id = {target}"),
    )
    .await;
    assert_eq!(changed, 1, "the tamper must have landed on one row");

    let status = store
        .verify_chain(&case_filter(&subject))
        .await
        .expect("verify");
    match status {
        crate::rbac::audit::ChainStatus::Broken { at_id, reason } => {
            assert_eq!(
                at_id,
                u64::try_from(target).expect("id"),
                "the edited record must be named"
            );
            assert_eq!(
                reason,
                ChainBreak::DigestMismatch,
                "editing a field must show up as a digest mismatch"
            );
        }
        other => panic!("an edited record must break the chain, got {other:?}"),
    }
}

/// Editing `granted` — the decision itself — is caught too. Pinned separately
/// because `granted` is the field an attacker would most want to flip.
#[tokio::test]
#[ignore]
async fn db_audit_flipping_the_decision_is_detected() {
    let _guard = pg_guard().await;
    let store = store().await;
    let subject = unique_subject("flip");

    let mut ids = Vec::new();
    for i in 0..3 {
        ids.push(
            store
                .append_entry_with_id(&row(&subject, "document:write", false, t(i)))
                .await
                .expect("append"),
        );
    }
    let target = ids[1];
    let changed = raw_sql(
        &store,
        format!("UPDATE {AUDIT_TABLE} SET granted = true WHERE id = {target}"),
    )
    .await;
    assert_eq!(changed, 1);

    match store
        .verify_chain(&case_filter(&subject))
        .await
        .expect("verify")
    {
        crate::rbac::audit::ChainStatus::Broken { at_id, reason } => {
            assert_eq!(at_id, u64::try_from(target).expect("id"));
            assert_eq!(reason, ChainBreak::DigestMismatch);
        }
        other => panic!("a flipped decision must break the chain, got {other:?}"),
    }
}

/// **(3) Deleting a record in the middle is detected at its successor.**
#[tokio::test]
#[ignore]
async fn db_audit_deleting_middle_record_is_detected() {
    let _guard = pg_guard().await;
    let store = store().await;
    let subject = unique_subject("delete");

    let mut ids = Vec::new();
    for i in 0..5 {
        ids.push(
            store
                .append_entry_with_id(&row(&subject, "document:read", true, t(i)))
                .await
                .expect("append"),
        );
    }
    let deleted = ids[2];
    let successor = ids[3];

    let removed = raw_sql(
        &store,
        format!("DELETE FROM {AUDIT_TABLE} WHERE id = {deleted}"),
    )
    .await;
    assert_eq!(removed, 1, "the delete must have removed exactly one row");

    match store
        .verify_chain(&case_filter(&subject))
        .await
        .expect("verify")
    {
        crate::rbac::audit::ChainStatus::Broken { at_id, reason } => {
            assert_eq!(
                at_id,
                u64::try_from(successor).expect("id"),
                "the successor of the deleted row is where the hole shows"
            );
            assert!(
                matches!(reason, ChainBreak::MissingLink { .. }),
                "a deletion must read as a dangling back-pointer, got {reason:?}"
            );
        }
        other => panic!("a deleted record must break the chain, got {other:?}"),
    }
}

/// **(4) Fifty concurrent appends produce fifty records and one linear chain.**
///
/// This is the direct evidence for the advisory lock. Without it, two appends
/// read the same predecessor and fork: the chain then breaks even though every
/// insert succeeded, so the assertion is both "all 50 landed" and "the links are
/// linear".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn db_audit_concurrent_appends_do_not_fork() {
    let _guard = pg_guard().await;
    let store = Arc::new(store().await);
    let subject = unique_subject("concurrent");
    take_table(&store).await;
    const N: usize = 50;

    // Each task gets its **own** connection. They all wait on one advisory lock,
    // and a shared pool deadlocks here: every task would hold a connection while
    // blocking on a lock whose holder needs one more connection to commit.
    // (Measured: fifty tasks on a ten-connection pool never completed.)
    // Connecting inside the task also mirrors the real case this guards —
    // several replicas, each with its own pool.
    let started = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for i in 0..N {
        let started = Arc::clone(&started);
        let subject = subject.clone();
        handles.push(tokio::spawn(async move {
            let own = DbAuditStore::new(connect().await);
            started.fetch_add(1, Ordering::SeqCst);
            own.append_entry(&row(&subject, "document:read", true, t(i as i64)))
                .await
        }));
    }
    for handle in handles {
        handle.await.expect("task").expect("concurrent append");
    }
    assert_eq!(
        started.load(Ordering::SeqCst),
        N,
        "every task must have reached the append"
    );

    let count = store
        .count_entries(Some(&subject), None)
        .await
        .expect("count");
    assert_eq!(
        count, N as u64,
        "every concurrent append must be one record"
    );

    match store
        .verify_chain(&AuditFilter::default())
        .await
        .expect("verify")
    {
        crate::rbac::audit::ChainStatus::Intact {
            checked,
            scope_end_is_head,
            scope_start_is_genesis,
            ..
        } => {
            assert_eq!(checked, N as u64, "all 50 records must be in the chain");
            assert!(scope_end_is_head, "the run must reach the head");
            assert!(
                scope_start_is_genesis,
                "the table holds only these 50 records"
            );
        }
        other => panic!(
            "concurrent appends must not fork the chain, got {other:?} \
             (this is what the advisory lock in append_entry_with_id prevents)"
        ),
    }

    // No two records may claim the same predecessor, checked directly: a fork
    // would still verify "intact" over the branch the verifier happened to walk
    // if the ids interleaved, but it can never hide duplicate back-pointers.
    let reply = store
        .connection()
        .execute(&raw::sql(
            format!(
                "SELECT COUNT(*) AS total, COUNT(DISTINCT prev_hash) AS distinct_prev \
                 FROM {AUDIT_TABLE} WHERE subject_id = $1"
            ),
            vec![Value::Text(subject.clone())],
        ))
        .await
        .expect("fork check");
    let Some((columns, cells)) = raw::first_row(&reply) else {
        panic!("fork check returned no row");
    };
    let total = raw::as_i64(raw::cell(columns, cells, "total").expect("total")).expect("i64");
    let distinct =
        raw::as_i64(raw::cell(columns, cells, "distinct_prev").expect("prev")).expect("i64");
    assert_eq!(
        total, distinct,
        "two records claiming the same predecessor is a fork: {total} rows but \
         only {distinct} distinct back-pointers"
    );
    release_table(&store).await;
}

/// **(5) `ensure_schema` is idempotent and safe from many replicas at once.**
#[tokio::test]
#[ignore]
async fn db_audit_ensure_schema_is_idempotent_and_concurrent_safe() {
    let _guard = pg_guard().await;
    let store = store().await;
    store.ensure_schema().await.expect("second ensure_schema");

    let mut handles = Vec::new();
    for _ in 0..8 {
        handles.push(tokio::spawn(async move {
            DbAuditStore::new(connect().await).ensure_schema().await
        }));
    }
    for handle in handles {
        handle
            .await
            .expect("task")
            .expect("concurrent ensure_schema must not fail");
    }
}

/// **(6) `query_entries` / `count_entries`: filters, paging and the empty case.**
#[tokio::test]
#[ignore]
async fn db_audit_query_and_count_filters_and_paging() {
    let _guard = pg_guard().await;
    let store = store().await;
    let subject = unique_subject("paging");
    let other = unique_subject("paging-other");

    // Ten rows for `subject`, alternating grants, one for `other`.
    for i in 0..10 {
        store
            .append_entry(&row(&subject, "document:read", i % 2 == 0, t(i)))
            .await
            .expect("append");
    }
    store
        .append_entry(&row(&other, "document:read", true, t(100)))
        .await
        .expect("append other");

    assert_eq!(
        store
            .count_entries(Some(&subject), None)
            .await
            .expect("count"),
        10
    );
    assert_eq!(
        store
            .count_entries(Some(&subject), Some(true))
            .await
            .expect("count grants"),
        5
    );
    assert_eq!(
        store
            .count_entries(Some(&subject), Some(false))
            .await
            .expect("count denials"),
        5
    );
    // The other subject's row is not counted for this one.
    assert_eq!(
        store
            .count_entries(Some(&other), None)
            .await
            .expect("count"),
        1
    );

    // Newest first, and the ordering is total (id breaks ties on created_at).
    let all = store
        .query_entries(Some(&subject), None, None, None)
        .await
        .expect("query");
    assert_eq!(all.len(), 10);
    let mut previous: Option<chrono::DateTime<chrono::Utc>> = None;
    for row in &all {
        if let Some(previous) = previous {
            assert!(
                row.created_at <= previous,
                "query_entries must return newest first"
            );
        }
        previous = Some(row.created_at);
    }

    // limit
    let first_two = store
        .query_entries(Some(&subject), None, Some(2), None)
        .await
        .expect("query limit");
    assert_eq!(first_two.len(), 2);
    assert_eq!(first_two[0].id, all[0].id);

    // offset: page 2 starts where page 1 ended.
    let page_two = store
        .query_entries(Some(&subject), None, Some(2), Some(2))
        .await
        .expect("query offset");
    assert_eq!(page_two.len(), 2);
    assert_eq!(page_two[0].id, all[2].id);
    assert_eq!(page_two[1].id, all[3].id);

    // limit + offset together, all ten via five pages of two, no repeats.
    let mut seen = HashSet::new();
    for page in 0..5 {
        let rows = store
            .query_entries(Some(&subject), None, Some(2), Some(page * 2))
            .await
            .expect("query page");
        assert_eq!(rows.len(), 2, "page {page}");
        for row in rows {
            assert!(seen.insert(row.id), "page {page} repeated a row");
        }
    }
    assert_eq!(seen.len(), 10);

    // An offset past the end is empty, not an error.
    assert!(store
        .query_entries(Some(&subject), None, Some(2), Some(100))
        .await
        .expect("query past the end")
        .is_empty());

    // An empty result: a subject that does not exist.
    let missing = unique_subject("missing");
    assert!(store
        .query_entries(Some(&missing), None, None, None)
        .await
        .expect("query missing subject")
        .is_empty());
    assert_eq!(
        store
            .count_entries(Some(&missing), None)
            .await
            .expect("count missing subject"),
        0
    );
}

///
/// "Deleting a middle record" is exactly what this case sets up. A prune whose
/// cutoff removes a *prefix* that runs to the start of the table is a different
/// situation: the surviving run then begins at a genesis-anchored record and
/// nothing in the table can contradict the truncated tail, which is the
/// documented boundary of an unanchored chain. This case therefore removes any
/// older row that the subject's first record might link to, so a successor with
/// a dangling back-pointer always exists and the assertion does not depend on
/// what an earlier test file left in the shared table.
#[tokio::test]
#[ignore]
async fn db_audit_prune_before_deletes_and_leaves_the_chain_honestly_broken() {
    let _guard = pg_guard().await;
    let store = store().await;
    let subject = unique_subject("prune");

    // The table is this case's alone, so the surviving run's first record always
    // has a predecessor to miss.
    take_table(&store).await;

    // Six rows: t(0..6). The cutoff sits just after the first, so **one** record
    // is pruned and **five** survive. Asymmetric on purpose: a store that
    // reported the surviving count instead of the deleted one would answer 5
    // where the test expects 1, so the two cannot cancel out. The first
    // survivor — and therefore the record the hole shows up at — is `ids[1]`.
    let mut ids = Vec::new();
    for i in 0..6 {
        ids.push(
            store
                .append_entry_with_id(&row(&subject, "document:read", true, t(i)))
                .await
                .expect("append"),
        );
    }
    let cutoff = t(1);
    // What the previous successor pointed at — read *before* the prune, because
    // after it that digest is exactly what is gone.
    let dangling = {
        let hashes = store
            .connection()
            .execute(&raw::sql(
                format!("SELECT entry_hash FROM {AUDIT_TABLE} WHERE id = $1"),
                vec![Value::I64(ids[0])],
            ))
            .await
            .expect("predecessor hash");
        match raw::first_row(&hashes) {
            Some((columns, cells)) => match raw::cell(columns, cells, "entry_hash").expect("col") {
                Value::Bytes(bytes) => bytes.clone(),
                other => panic!("expected BYTEA, got {other:?}"),
            },
            None => panic!("the row about to be pruned must still be readable"),
        }
    };
    // `take_table` above emptied the table, so this case's six rows are the
    // whole of it and the deleted count is exact — which is what makes a store
    // that reports the surviving count instead detectable here.
    let deleted = store.prune_before(cutoff).await.expect("prune");
    assert_eq!(
        deleted, 1,
        "prune_before must report the number it deleted (one of six), not the \
         number that survived (five)"
    );

    let remaining = store
        .query_entries(Some(&subject), None, None, None)
        .await
        .expect("query after prune");
    assert_eq!(remaining.len(), 5, "five records survive the cutoff");
    for row in &remaining {
        assert!(
            row.created_at >= cutoff,
            "prune_before must keep records at or after the cutoff"
        );
    }

    // Idempotent: the same cutoff again deletes nothing **of this case's**.
    let again = store.prune_before(cutoff).await.expect("second prune");
    assert_eq!(
        store
            .count_entries(Some(&subject), None)
            .await
            .expect("count"),
        5,
        "a second prune at the same cutoff removes nothing"
    );
    let _ = again;

    // The surviving run's first record no longer has a predecessor: the chain
    // is broken, at that record, and the verifier says so instead of pretending
    // the history is whole.
    // The surviving run's first record still points at the deleted one — this is
    // the visible hole, and its edge exists whenever pruning is not done in
    // timestamp order.
    //
    // It is genuinely *undetectable* when pruning removed a tail-shaped prefix:
    // the surviving run then starts at one of the table's genesis-anchored rows
    // (the chain has no predecessor to miss), and past that truncated tail
    // nothing in the table is left to contradict. That is the documented
    // boundary of an unanchored chain, and the case must record it rather than
    // assert an `Intact`/`Broken` answer that depends on which ran first.
    let surviving_edge = store
        .connection()
        .execute(&raw::sql(
            format!("SELECT prev_hash FROM {AUDIT_TABLE} WHERE id = $1"),
            vec![Value::I64(ids[1])],
        ))
        .await
        .expect("successor prev_hash");
    let Some((columns, cells)) = raw::first_row(&surviving_edge) else {
        panic!("the first surviving record must exist");
    };
    let edge = match raw::cell(columns, cells, "prev_hash").expect("prev_hash") {
        Value::Bytes(bytes) => bytes.clone(),
        other => panic!("expected BYTEA, got {other:?}"),
    };
    assert_eq!(
        edge, dangling,
        "the surviving record still points at the pruned one: pruning must not relink"
    );

    // The hole is observable *in the table* whatever the verifier says about it:
    // the record this case kept points at a digest no row carries any more.
    let reply = store
        .connection()
        .execute(&raw::sql(
            format!(
                "SELECT COUNT(*) AS n FROM {AUDIT_TABLE} a                  WHERE NOT EXISTS (SELECT 1 FROM {AUDIT_TABLE} b WHERE b.entry_hash = a.prev_hash)"
            ),
            Vec::new(),
        ))
        .await
        .expect("dangling check");
    let Some((columns, cells)) = raw::first_row(&reply) else {
        panic!("dangling check returned no row");
    };
    let dangling_rows = raw::as_i64(raw::cell(columns, cells, "n").expect("n")).expect("i64");
    assert!(
        dangling_rows >= 1,
        "the pruned predecessor must leave at least one row pointing at a digest no \
         row carries - that back-pointer is the only trace the deletion leaves"
    );

    // What the verifier says about the surviving run: it starts mid-chain, and
    // that is reported at the first survivor rather than passed off as whole.
    match store
        .verify_chain(&AuditFilter::default())
        .await
        .expect("verify")
    {
        crate::rbac::audit::ChainStatus::Broken { at_id, .. } => {
            assert_eq!(
                at_id,
                u64::try_from(ids[1]).expect("id"),
                "the break must be reported at the first surviving record"
            );
        }
        crate::rbac::audit::ChainStatus::Intact { checked, .. } => panic!(
            "deleting rows in front of a surviving run must be reported as broken: \
             the run's first record is not anchored at the genesis, so an Intact \
             verdict over it would hide the deletion (checked={checked})"
        ),
    }

    // And the survivor still points at the pruned record's digest, which no row
    // carries any more: the link is broken, not merely unanchored. (Verified above
    // as `edge == dangling`; the direct query is the corroboration an operator
    // would run.)
    let dangling_rows = {
        let reply = store
            .connection()
            .execute(&raw::sql(
                format!(
                    "SELECT COUNT(*) AS n FROM {AUDIT_TABLE} a \
                     WHERE NOT EXISTS (SELECT 1 FROM {AUDIT_TABLE} b WHERE b.entry_hash = a.prev_hash)"
                ),
                Vec::new(),
            ))
            .await
            .expect("dangling rows");
        let Some((columns, cells)) = raw::first_row(&reply) else {
            panic!("dangling query returned no row");
        };
        raw::as_i64(raw::cell(columns, cells, "n").expect("n")).expect("i64")
    };
    assert!(
        dangling_rows >= 1,
        "at least the surviving run's head must point at a digest no row carries"
    );

    release_table(&store).await;
}

/// `RetentionPolicy` is a value: it computes a cutoff and prunes nothing by
/// itself, and `prune_with` applies exactly that cutoff.
#[tokio::test]
#[ignore]
async fn db_audit_retention_policy_cutoff_is_applied_by_prune_with() {
    let _guard = pg_guard().await;
    let store = store().await;
    let subject = unique_subject("retention");

    // One row ~200 days old, one from today: a 180-day policy prunes the first.
    let old = chrono::Utc::now() - Duration::days(200);
    store
        .append_entry(&row(&subject, "document:read", true, old))
        .await
        .expect("append old");
    store
        .append_entry(&row(&subject, "document:read", true, chrono::Utc::now()))
        .await
        .expect("append new");

    let policy = RetentionPolicy::mlps_level3();
    assert_eq!(
        policy.keep_days,
        RetentionPolicy::MLPS_LEVEL3_FLOOR_DAYS,
        "the 等保三级 floor is 180 days"
    );
    assert!(
        policy.cutoff(chrono::Utc::now()) > old,
        "a 180-day window puts a 200-day-old record before the cutoff"
    );

    store.prune_with(policy).await.expect("prune_with");

    let remaining = store
        .query_entries(Some(&subject), None, None, None)
        .await
        .expect("query");
    assert_eq!(remaining.len(), 1, "only the recent record survives");
    assert!(remaining[0].created_at > old);
}

/// **(8) The sink adapts the store to `AuditSink`: what it accepts is what the
/// store holds, with the store's ids and seals.**
#[tokio::test]
#[ignore]
async fn db_audit_sink_appends_queries_and_counts_through_the_store() {
    let _guard = pg_guard().await;
    let store = Arc::new(store().await);
    let sink = PersistentAuditSink::new(store.clone());
    let subject = unique_subject("sink");
    take_table(&store).await;

    for i in 0..4 {
        sink.append(entry(&subject, "document:read", i % 2 == 0))
            .await;
    }
    assert_eq!(
        sink.failures(),
        0,
        "a healthy store must not report failures"
    );
    assert_eq!(sink.succeeded(), 4);

    let all = sink
        .query(&AuditFilter {
            subject_id: Some(subject.clone()),
            ..Default::default()
        })
        .await;
    assert_eq!(all.len(), 4, "what append accepted must be queryable");
    assert!(
        all.iter().all(|e| e.id > 0),
        "the sink must expose the store's ids, not zeros"
    );
    assert!(
        all.iter().all(|e| e.seal.is_some()),
        "records read back through the sink carry their seals"
    );

    // `granted` is pushed down; `limit` is applied at the sink.
    let denied = sink
        .query(&AuditFilter {
            subject_id: Some(subject.clone()),
            granted: Some(false),
            ..Default::default()
        })
        .await;
    assert_eq!(denied.len(), 2);

    let limited = sink
        .query(&AuditFilter {
            subject_id: Some(subject.clone()),
            limit: Some(2),
            ..Default::default()
        })
        .await;
    assert_eq!(limited.len(), 2, "filter.limit applies at the sink");

    assert_eq!(
        sink.count(&AuditFilter {
            subject_id: Some(subject.clone()),
            ..Default::default()
        })
        .await,
        4
    );

    // The sink's verification route is the store's, and the table is this case's.
    let status = sink
        .audit_chain_sink()
        .expect("the persistent sink chains")
        .verify_chain(&AuditFilter::default())
        .await
        .expect("verify through the sink");
    assert!(
        matches!(status, crate::rbac::audit::ChainStatus::Intact { .. }),
        "an untouched sink-written run verifies, got {status:?}"
    );
    release_table(&store).await;
}

/// A store that always fails: `append` must count it and return, not panic, and
/// `failures()` must be the evidence.
#[tokio::test]
#[ignore]
async fn db_audit_sink_counts_store_failures_without_panicking() {
    struct FailingStore;

    #[async_trait::async_trait]
    impl PersistentAuditStore for FailingStore {
        async fn append_entry(&self, _row: &AuditRow) -> anyhow::Result<()> {
            Err(anyhow::anyhow!("the database is on fire"))
        }
        async fn query_entries(
            &self,
            _subject_id: Option<&str>,
            _granted: Option<bool>,
            _limit: Option<usize>,
            _offset: Option<usize>,
        ) -> anyhow::Result<Vec<AuditRow>> {
            Err(anyhow::anyhow!("the database is on fire"))
        }
        async fn count_entries(
            &self,
            _subject_id: Option<&str>,
            _granted: Option<bool>,
        ) -> anyhow::Result<u64> {
            Err(anyhow::anyhow!("the database is on fire"))
        }
    }

    // No guard: nothing here touches the database. It stays in this suite so the
    // sink's failure path is proven in the same run as its success path.
    let sink = PersistentAuditSink::new(Arc::new(FailingStore));
    assert_eq!(sink.failures(), 0);

    for _ in 0..3 {
        // If `append` propagated instead of counting, this call is where a panic
        // would surface, and the assertion below would never be reached.
        sink.append(entry("alice", "document:read", true)).await;
    }
    assert_eq!(
        sink.failures(),
        3,
        "every failed append must be counted, not swallowed"
    );
    assert_eq!(sink.succeeded(), 0);

    // Reads fail too; the sink reports empty rather than pretending, and the
    // failure count is about appends.
    assert!(sink.query(&AuditFilter::default()).await.is_empty());
    assert_eq!(sink.count(&AuditFilter::default()).await, 0);
    assert_eq!(sink.failures(), 3);
}
