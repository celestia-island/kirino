//! PostgreSQL-backed audit log (feature `audit-db`): durable, append-only and
//! hash-chained decisions, plus the retention path that prunes them.
//!
//! The in-memory [`AuditSink`](crate::rbac::audit::AuditSink) is a ring buffer:
//! it drops the oldest entries on overflow and it is gone on restart, so it can
//! neither answer "what happened three months ago" nor survive the process whose
//! actions it records. This module puts the same decisions in a table and seals
//! each one into a chain, which is what turns the trail into evidence.
//!
//! | Piece | Type | Table |
//! | --- | --- | --- |
//! | storage | [`DbAuditStore`] | [`AUDIT_TABLE`] |
//! | `AuditSink` adapter | [`PersistentAuditSink`] | the same |
//!
//! # Deployment
//!
//! **Call [`DbAuditStore::ensure_schema`] once from the host's initialization
//! path, at boot.** It is the only statement that issues DDL. DDL on the request
//! path would fail with `permission denied for schema public` for the role a
//! production deployment should actually be running as — the one that does *not*
//! hold `CREATE`. A deployment that prefers its own migrations can create the
//! table from the DDL documented on [`AUDIT_TABLE`] instead; the store never
//! insists on creating it.
//!
//! # Tamper evidence
//!
//! Every append reads the previous row's `entry_hash` and writes
//! `entry_hash = SHA-256(prev_hash ‖ canonical(entry))`, so the table is a chain
//! ([`crate::rbac::audit::chain`] documents the canonical form and, importantly,
//! **the boundary of what the chain proves**).
//!
//! Verification is a recomputation, not a comparison of stored digests to each
//! other: [`DbAuditStore::verify_chain`] rebuilds each record's canonical bytes
//! **from the row's current columns** and hashes them. That is why the table
//! stores the verdict as the JSON this crate's own `serde` form produces and why
//! the seal covers exactly what can be reconstructed from the row. A column the
//! seal covers but the table does not keep would make every record verify as
//! broken; a column the table keeps but the seal ignores (see
//! [`DbAuditStore::verify_chain`]) would leave a field editable without trace.
//!
//! An edit or a deletion therefore shows up as [`ChainStatus::Broken`] naming the
//! record. A rewrite of the whole chain with recomputed digests does not, and
//! cannot without a key or an external anchor: that is what `REVOKE UPDATE,
//! DELETE` plus a WORM archive are for. Read the chain module's "boundary"
//! section before describing this store as tamper-proof.
//!
//! # Concurrency: why the append takes a lock
//!
//! `BIGSERIAL` hands out *ids*, not *positions in a chain*. Two concurrent
//! appends that each read the current last `entry_hash` and then insert would
//! both link to the same predecessor — a fork. The rows would each be
//! self-consistent, the ids would be in order, and the trail would look fine to
//! anything that did not walk the links. The append therefore runs in a
//! transaction that first takes
//! `pg_advisory_xact_lock(`[`APPEND_LOCK_KEY`]`)` (selected `::text`: without the
//! cast PostgreSQL returns a `VOID` column the driver cannot decode), then reads
//! the head, then inserts, then commits. The lock is released by the commit, so
//! the next append reads what this one wrote. Concurrent appends serialise —
//! they are not dropped and not interleaved — so fifty callers produce fifty
//! records and one linear chain.
//!
//! Ids can still be *gaps* rather than a contiguous sequence — a failed insert
//! consumes its sequence value — which is why the verifier never assumes
//! `id + 1` is the next record and follows the links instead. That is also why
//! [`ChainBreak::MissingLink`](crate::rbac::audit::ChainBreak) rather than "id
//! skips a number" is the evidence of a deletion.
//!
//! # Retention
//!
//! [`DbAuditStore::prune_before`] deletes rows older than a cutoff and reports
//! how many it deleted. **It does not repair the chain**, and it must not: the
//! records are gone, and a verifier that "fixed up" the successor's `prev_hash`
//! would be erasing the evidence that records ever existed.
//! [`DbAuditStore::verify_chain`] therefore reports `Broken` at the first record
//! after the cut, which is the honest answer — the trail has a hole starting
//! there, produced by an authorized retention job rather than by an attacker.
//! Export (or archive) before pruning, and record where the break is.
//!
//! [`RetentionPolicy`] carries the retention window and **runs nothing on its
//! own**: no timer, no background task, no call at boot. The operator's
//! scheduler decides when to export and when to prune, because only the
//! deployment knows what its export target is and whether it succeeded.

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use lacrymira::Value;
use lacrymira_pg::{PgExecutor, PgTransaction};

use crate::{
    database::raw,
    rbac::{
        audit::{
            chain::{self, ChainBreak, ChainStatus},
            seal::{self, AuditSeal, CHAIN_HASH_LEN},
            AuditChainSink, AuditEntry, AuditFilter, AuditSink, AuditVerdict,
        },
        store::persistence::{AuditRow, PersistentAuditStore},
    },
};

/// The audit table (schema contract).
///
/// ```sql
/// CREATE TABLE IF NOT EXISTS kirino_audit_log (
///     id             BIGSERIAL PRIMARY KEY,
///     subject_id     TEXT NOT NULL,
///     subject_type   TEXT NOT NULL,
///     permission     TEXT NOT NULL,
///     endpoint       TEXT NOT NULL,
///     granted        BOOLEAN NOT NULL,
///     created_at     TIMESTAMPTZ NOT NULL,
///     risk_score     DOUBLE PRECISION NULL,
///     autonomy_level TEXT NULL,
///     verdict        JSONB NULL,
///     prev_hash      BYTEA NOT NULL,
///     entry_hash     BYTEA NOT NULL
/// );
/// -- plus (created_at DESC, id DESC) and (subject_id, created_at DESC)
/// -- indexes, created by ensure_schema.
/// ```
///
/// One row per decision, in the order it was chained. `id` is the storage
/// identity; `created_at` is when the decision happened and is the ordering key
/// for queries (newest first). `prev_hash`/`entry_hash` are the seal, a `BYTEA`
/// pair of raw SHA-256 digests (32 bytes each; [`crate::rbac::audit::chain`]
/// documents the digest).
///
/// `verdict` is the whole [`AuditVerdict`] as JSON, kept because the verifier
/// recomputes the digest over it — see the module docs. `risk_score` and
/// `autonomy_level` duplicate two fields of that JSON so filters can select on
/// them without parsing; they are derived columns and are **not** covered by the
/// seal, so an edit to them alone is not detected (an audit investigator reads
/// `verdict`, which is). That is a deliberate trade: the alternative is an index
/// on an expression over JSON, which no query in this crate uses.
///
/// There is **no** `updated_at` column and no trigger: the table is append-only
/// by contract, and `REVOKE UPDATE, DELETE` from the application's role is what
/// enforces it (see the module's tamper-evidence section).
pub const AUDIT_TABLE: &str = "kirino_audit_log";

/// The columns [`AUDIT_TABLE`] has, in the order the readers below expect them.
const AUDIT_COLUMNS: &str = "id, subject_id, subject_type, permission, endpoint, granted, \
                             created_at, risk_score, autonomy_level, verdict, prev_hash, \
                             entry_hash";

/// Advisory-lock key serialising "read the head hash, then append" across every
/// replica (spelled `kirino` + `ad` in ASCII; arbitrary, it only has to be
/// stable and not collide with another advisory-lock user in the same
/// database).
///
/// One key for the whole table, not one per subject: the chain is global, so two
/// appends of *different* subjects still contend for the same predecessor.
pub const APPEND_LOCK_KEY: i64 = 0x6b69_7269_6e6f_6164;

/// Advisory-lock key for the schema warm-up (spelled `kirino` + `as`).
///
/// Distinct from [`APPEND_LOCK_KEY`]: a replica booting must not queue behind
/// the stream of appends, and an append must not queue behind a `CREATE TABLE`.
const SCHEMA_LOCK_KEY: i64 = 0x6b69_7269_6e6f_6173;

/// The `limit` [`PersistentAuditSink::query`] applies when the caller passes
/// `None`.
///
/// The audit trail can grow past any size a response should carry, so the sink
/// never asks the database for "everything": `AuditFilter::limit` is the
/// caller's bound and this is the floor.
pub const DEFAULT_QUERY_LIMIT: usize = 1_000;

/// A stored instant as an RFC 3339 string, the wire form lacrymira's
/// `Value::Timestamp` carries.
fn stamp(value: DateTime<Utc>) -> Value {
    Value::Timestamp(value.to_rfc3339())
}

/// A stored instant read back out of a reply.
fn as_stamp(v: &Value) -> Result<DateTime<Utc>> {
    let text = raw::as_text(v)?;
    Ok(DateTime::parse_from_rfc3339(&text)
        .with_context(|| format!("{text:?} is not an RFC 3339 timestamp"))?
        .with_timezone(&Utc))
}

/// A `BYTEA`-shaped value as bytes, refusing a non-blob cell.
fn as_bytes(v: &Value) -> Result<Vec<u8>> {
    match v {
        Value::Bytes(b) => Ok(b.clone()),
        other => Err(anyhow::anyhow!("expected a BYTEA value, got {other:?}")),
    }
}

/// PostgreSQL-backed [`PersistentAuditStore`].
///
/// # Errors and what they mean
///
/// Every method returns the driver error rather than an empty result: a store
/// that cannot be read has not proved there is nothing there. In particular
/// `query_entries` returning `Ok(vec![])` means "the filters selected no rows",
/// never "the database was unreachable".
#[derive(Debug, Clone)]
pub struct DbAuditStore {
    conn: PgExecutor,
}

impl DbAuditStore {
    /// A store over [`AUDIT_TABLE`].
    ///
    /// Stores the connection only: no DDL, no probe, no round trip. Call
    /// [`ensure_schema`](Self::ensure_schema) once from the host's
    /// initialization path.
    #[must_use]
    pub fn new(conn: PgExecutor) -> Self {
        Self { conn }
    }

    /// A store over a database URL, for hosts that pass the DSN rather than a
    /// pool handle.
    ///
    /// # Errors
    ///
    /// The connection error: a bad URL, an unreachable server, or failed
    /// authentication.
    pub async fn from_url(url: &str) -> Result<Self> {
        let conn = PgExecutor::connect(url)
            .await
            .with_context(|| "connecting to the audit database".to_string())?;
        Ok(Self::new(conn))
    }

    /// The connection handle, for operators and tests that need to read or
    /// (deliberately) tamper with the table directly.
    #[must_use]
    pub fn connection(&self) -> &PgExecutor {
        &self.conn
    }

    /// Create [`AUDIT_TABLE`] and its indexes if they are absent.
    ///
    /// Idempotent and safe from several replicas booting at once: the DDL runs
    /// in a transaction that first takes a transaction-scoped advisory lock, so
    /// the replicas serialise and the losers find the table already there.
    /// `CREATE TABLE IF NOT EXISTS` alone is not enough — PostgreSQL can fail the
    /// loser of a concurrent create with a `pg_type` unique violation.
    ///
    /// The advisory lock is selected as `::text`. Without the cast PostgreSQL
    /// returns a `VOID` column, which the driver cannot decode.
    ///
    /// # Errors
    ///
    /// The database error when the DDL fails — including `permission denied`,
    /// which is what a role without `CREATE` sees here and the reason this is not
    /// on the hot path.
    pub async fn ensure_schema(&self) -> Result<()> {
        let mut txn = self.conn.begin().await?;
        txn.execute(&raw::sql(
            "SELECT pg_advisory_xact_lock($1)::text AS locked",
            vec![Value::I64(SCHEMA_LOCK_KEY)],
        ))
        .await?;
        txn.execute(&raw::sql(
            format!(
                "CREATE TABLE IF NOT EXISTS {AUDIT_TABLE} ( \
                    id BIGSERIAL PRIMARY KEY, \
                    subject_id TEXT NOT NULL, \
                    subject_type TEXT NOT NULL, \
                    permission TEXT NOT NULL, \
                    endpoint TEXT NOT NULL, \
                    granted BOOLEAN NOT NULL, \
                    created_at TIMESTAMPTZ NOT NULL, \
                    risk_score DOUBLE PRECISION NULL, \
                    autonomy_level TEXT NULL, \
                    verdict JSONB NULL, \
                    prev_hash BYTEA NOT NULL, \
                    entry_hash BYTEA NOT NULL \
                )"
            ),
            Vec::new(),
        ))
        .await?;
        txn.execute(&raw::sql(
            format!(
                "CREATE INDEX IF NOT EXISTS {AUDIT_TABLE}_created_at_idx \
                 ON {AUDIT_TABLE} (created_at DESC, id DESC)"
            ),
            Vec::new(),
        ))
        .await?;
        txn.execute(&raw::sql(
            format!(
                "CREATE INDEX IF NOT EXISTS {AUDIT_TABLE}_subject_idx \
                 ON {AUDIT_TABLE} (subject_id, created_at DESC)"
            ),
            Vec::new(),
        ))
        .await?;
        txn.commit().await?;
        Ok(())
    }

    /// Deletes every entry whose `created_at` is **strictly before** `cutoff`,
    /// reporting how many were deleted.
    ///
    /// # This breaks the chain, on purpose, and the break stays visible
    ///
    /// After a prune the surviving records are those from `cutoff` onwards, and
    /// the oldest of them still points at a predecessor that no longer exists.
    /// [`DbAuditStore::verify_chain`] reports that as [`ChainStatus::Broken`] at
    /// the first surviving record — it does not skip the gap, relink the chain,
    /// or treat a truncated history as intact. Nothing in this store ever
    /// rewrites a `prev_hash`: a retention hole is a fact about the trail, not a
    /// defect to repair.
    ///
    /// So the order is: **export or archive first, then prune, then verify and
    /// record where the break is.** On a deployment where nothing was ever
    /// pruned, verification is `Intact`; after a prune it is `Broken` at the cut,
    /// and that is the expected, reportable answer. A verifier that reported
    /// `Intact` here would be lying about deleted evidence.
    ///
    /// Idempotent: a second call with the same cutoff deletes nothing and reports
    /// 0.
    ///
    /// The delete does not take [`APPEND_LOCK_KEY`]: it only removes rows, and a
    /// concurrent append reads the head with `ORDER BY id DESC`, which pruning
    /// cannot move. What pruning *can* do is delete the row an in-flight append
    /// was about to link to; that append still succeeds and still writes a seal
    /// pointing at a digest no longer in the table, which the next verification
    /// reports. Prune on an operator schedule against a cutoff well behind `now`
    /// and the window never opens.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn prune_before(&self, cutoff: DateTime<Utc>) -> Result<u64> {
        let reply = self
            .conn
            .execute(&raw::sql(
                format!("DELETE FROM {AUDIT_TABLE} WHERE created_at < $1"),
                vec![stamp(cutoff)],
            ))
            .await?;
        Ok(raw::affected(&reply))
    }

    /// [`prune_before`](Self::prune_before) with the cutoff derived from a
    /// [`RetentionPolicy`]: keeps everything at or after `now − keep_days`.
    ///
    /// A convenience for a host that already holds a policy value. It runs
    /// **nothing** on a schedule — that is the host's timer, and the
    /// export-before-prune discipline still applies.
    ///
    /// # Errors
    ///
    /// The database error.
    pub async fn prune_with(&self, policy: RetentionPolicy) -> Result<u64> {
        self.prune_before(policy.cutoff(Utc::now())).await
    }

    /// Re-verifies the chain over `filter`'s selection, reading the rows oldest
    /// first and recomputing each digest from the row's own columns.
    ///
    /// On top of the pure verifier
    /// ([`chain::verify_chain`](crate::rbac::audit::chain::verify_chain)) this
    /// answers one question the pure function cannot: whether the newest record
    /// it checked is the newest record in the table. If it is not — because
    /// `filter.until` excluded newer rows, or because the newest records were
    /// deleted — [`ChainStatus::Intact`] comes back with `scope_end_is_head:
    /// false`.
    ///
    /// `filter.limit`, `filter.permission` and `filter.min_risk` are ignored: a
    /// verdict is about a contiguous run of records, and dropping records from
    /// the middle of it would report every dropped record as a break. Selections
    /// that do not cut runs are honoured (`subject_id`, `granted`, `since`,
    /// `until`).
    ///
    /// An inverted range (`since > until`) reports
    /// [`ChainBreak::InvertedRange`] rather than an empty `Intact`.
    ///
    /// # What an `Intact` verdict does not cover
    ///
    /// The digest covers the decision's content (see the canonical form); the
    /// two derived columns `risk_score` and `autonomy_level` are not part of it,
    /// so editing only those is not detected here. `verdict` — the JSON an
    /// investigator actually reads — is covered.
    ///
    /// # Errors
    ///
    /// The database error, plus a decode error for a row this code cannot read
    /// (anything but exactly 32-byte digests).
    pub async fn verify_chain(&self, filter: &AuditFilter) -> Result<ChainStatus> {
        if let (Some(since), Some(until)) = (filter.since, filter.until) {
            if since > until {
                return Ok(ChainStatus::Broken {
                    at_id: 0,
                    reason: ChainBreak::InvertedRange,
                });
            }
        }

        let mut where_sql = String::from("TRUE");
        let mut params: Vec<Value> = Vec::new();
        push_run_filter(&mut where_sql, &mut params, filter);

        let reply = self
            .conn
            .execute(&raw::sql(
                format!("SELECT {AUDIT_COLUMNS} FROM {AUDIT_TABLE} WHERE {where_sql} ORDER BY id"),
                params,
            ))
            .await?;
        let entries = read_entries(&reply)?;

        let mut status = chain::verify_chain(&entries);

        if let ChainStatus::Intact {
            ref mut scope_end_is_head,
            ..
        } = status
        {
            let reply = self
                .conn
                .execute(&raw::sql(
                    format!("SELECT id FROM {AUDIT_TABLE} ORDER BY id DESC LIMIT 1"),
                    Vec::new(),
                ))
                .await?;
            let head = match raw::first_row(&reply) {
                Some((columns, row)) => Some(raw::as_i64(raw::cell(columns, row, "id")?)?),
                None => None,
            };
            let last_checked = entries.last().map(|e| e.id);
            *scope_end_is_head = match (head, last_checked) {
                (Some(head), Some(last)) => u64::try_from(head).ok() == Some(last),
                // Nothing selected: the range reaches the head only if the
                // table is empty, and an empty table has no head to truncate.
                (None, _) => true,
                (Some(_), None) => false,
            };
        }

        Ok(status)
    }

    /// The newest row's `entry_hash`, or `None` on an empty table.
    ///
    /// Must run inside the append's transaction, after the advisory lock — see
    /// the module's concurrency section. Private for that reason: called outside
    /// the lock the digest may already be stale.
    async fn head_hash(txn: &mut PgTransaction) -> Result<Option<[u8; CHAIN_HASH_LEN]>> {
        let reply = txn
            .execute(&raw::sql(
                format!("SELECT entry_hash FROM {AUDIT_TABLE} ORDER BY id DESC LIMIT 1"),
                Vec::new(),
            ))
            .await?;
        let Some((columns, row)) = raw::first_row(&reply) else {
            return Ok(None);
        };
        let bytes = as_bytes(raw::cell(columns, row, "entry_hash")?)?;
        let digest = <[u8; CHAIN_HASH_LEN]>::try_from(bytes.as_slice()).with_context(|| {
            format!(
                "stored entry_hash is {} bytes, expected {CHAIN_HASH_LEN}",
                bytes.len()
            )
        })?;
        Ok(Some(digest))
    }
}

#[async_trait::async_trait]
impl PersistentAuditStore for DbAuditStore {
    /// Appends one entry, linking it into the chain.
    ///
    /// Never deduplicates and never updates in place: a second identical decision
    /// is a second record, because two decisions that look alike are still two
    /// decisions. Any `seal` the caller set is **replaced** — the store owns the
    /// links, and a caller-supplied one would be a guess.
    async fn append_entry(&self, row: &AuditRow) -> Result<()> {
        self.append_entry_with_id(row).await.map(|_| ())
    }

    /// [`append_entry`](Self::append_entry), returning the id `BIGSERIAL`
    /// assigned.
    async fn append_entry_with_id(&self, row: &AuditRow) -> Result<i64> {
        let mut txn = self.conn.begin().await?;
        txn.execute(&raw::sql(
            "SELECT pg_advisory_xact_lock($1)::text AS locked",
            vec![Value::I64(APPEND_LOCK_KEY)],
        ))
        .await?;
        let previous = Self::head_hash(&mut txn).await?;

        let entry = entry_from_row(row)?;
        let prev_hash = previous.unwrap_or(seal::GENESIS_PREV_HASH);
        let seal = AuditSeal::following(&prev_hash, &entry);
        let risk = entry.verdict.as_ref().map(|v| v.risk_score);
        let autonomy = entry.verdict.as_ref().map(|v| v.autonomy_level.clone());
        // The JSON the seal covers *is* the JSON stored here, so a reader can
        // rebuild the digest from the row (see the module docs).
        let verdict = entry
            .verdict
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .context("serializing the verdict for storage")?
            .map_or(Value::Null, |value| Value::Json(value.to_string()));

        let reply = txn
            .execute(&raw::sql(
                format!(
                    "INSERT INTO {AUDIT_TABLE} \
                        (subject_id, subject_type, permission, endpoint, granted, created_at, \
                         risk_score, autonomy_level, verdict, prev_hash, entry_hash) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
                     RETURNING id"
                ),
                vec![
                    Value::Text(entry.subject_id.clone()),
                    Value::Text(entry.subject_type.clone()),
                    Value::Text(entry.permission.clone()),
                    Value::Text(entry.endpoint.clone()),
                    Value::Bool(entry.granted),
                    stamp(entry.created_at),
                    risk.map_or(Value::Null, Value::F64),
                    autonomy.map_or(Value::Null, Value::Text),
                    verdict,
                    Value::Bytes(seal.prev_hash.to_vec()),
                    Value::Bytes(seal.entry_hash.to_vec()),
                ],
            ))
            .await?;
        let id = match raw::first_row(&reply) {
            Some((columns, cells)) => raw::as_i64(raw::cell(columns, cells, "id")?)?,
            None => return Err(anyhow::anyhow!("the append returned no row id")),
        };
        txn.commit().await?;
        Ok(id)
    }

    /// Newest first, `limit`/`offset` applied after the ordering, with the
    /// optional `subject_id` and `granted` filters.
    ///
    /// The subset of [`AuditFilter`] this SPI carries; the wider filter is
    /// [`PersistentAuditSink`]'s job.
    async fn query_entries(
        &self,
        subject_id: Option<&str>,
        granted: Option<bool>,
        limit: Option<usize>,
        offset: Option<usize>,
    ) -> Result<Vec<AuditRow>> {
        let mut where_sql = String::from("TRUE");
        let mut params: Vec<Value> = Vec::new();
        if let Some(subject) = subject_id {
            params.push(Value::Text(subject.to_string()));
            where_sql.push_str(&format!(" AND subject_id = ${}", params.len()));
        }
        if let Some(granted) = granted {
            params.push(Value::Bool(granted));
            where_sql.push_str(&format!(" AND granted = ${}", params.len()));
        }

        // `id DESC` breaks ties on `created_at`: two decisions made in the same
        // microsecond must still page deterministically, or an `offset` walk
        // can repeat one row and skip another.
        let mut sql = format!(
            "SELECT {AUDIT_COLUMNS} FROM {AUDIT_TABLE} WHERE {where_sql} \
             ORDER BY created_at DESC, id DESC"
        );
        if let Some(limit) = limit {
            params.push(Value::I64(
                i64::try_from(limit).context("limit is out of range")?,
            ));
            sql.push_str(&format!(" LIMIT ${}", params.len()));
        }
        if let Some(offset) = offset {
            params.push(Value::I64(
                i64::try_from(offset).context("offset is out of range")?,
            ));
            sql.push_str(&format!(" OFFSET ${}", params.len()));
        }

        let reply = self.conn.execute(&raw::sql(sql, params)).await?;
        read_rows(&reply)
    }

    /// Counts entries matching `subject_id` / `granted`; paging arguments are
    /// not involved, so the count is the size of the paged result.
    async fn count_entries(&self, subject_id: Option<&str>, granted: Option<bool>) -> Result<u64> {
        let mut where_sql = String::from("TRUE");
        let mut params: Vec<Value> = Vec::new();
        if let Some(subject) = subject_id {
            params.push(Value::Text(subject.to_string()));
            where_sql.push_str(&format!(" AND subject_id = ${}", params.len()));
        }
        if let Some(granted) = granted {
            params.push(Value::Bool(granted));
            where_sql.push_str(&format!(" AND granted = ${}", params.len()));
        }
        let reply = self
            .conn
            .execute(&raw::sql(
                format!("SELECT COUNT(*) AS n FROM {AUDIT_TABLE} WHERE {where_sql}"),
                params,
            ))
            .await?;
        let Some((columns, row)) = raw::first_row(&reply) else {
            return Ok(0);
        };
        let n = raw::as_i64(raw::cell(columns, row, "n")?)?;
        u64::try_from(n).context("a negative count came back from the database")
    }

    /// See [`DbAuditStore::verify_chain`].
    async fn verify_chain(&self, filter: &AuditFilter) -> Result<ChainStatus> {
        DbAuditStore::verify_chain(self, filter).await
    }
}

/// Builds the [`AuditEntry`] a row will be sealed (and stored) as.
///
/// `row.id` is deliberately not part of the digest — it is assigned by
/// `BIGSERIAL` *after* the digest is computed — so it is dropped here. The
/// verdict is required: a chained record's digest covers its verdict, and a
/// `NULL` verdict stores as `{}`, which would then verify as its own default
/// rather than as the "unscored" the caller meant.
fn entry_from_row(row: &AuditRow) -> Result<AuditEntry> {
    let verdict = match row.verdict {
        None => None,
        Some(ref value) => Some(
            serde_json::from_value::<AuditVerdict>(value.clone()).with_context(|| {
                format!("audit row for {:?} has a malformed verdict", row.subject_id)
            })?,
        ),
    };
    Ok(AuditEntry {
        id: 0,
        subject_id: row.subject_id.clone(),
        subject_type: row.subject_type.clone(),
        permission: row.permission.clone(),
        endpoint: row.endpoint.clone(),
        granted: row.granted,
        // Truncated to what `TIMESTAMPTZ` can give back, so the digest covers
        // exactly the stored value. Without this every row whose `created_at`
        // carried sub-microsecond digits would fail to recompute — which is
        // 999 in 1000 rows, since `Utc::now()` has nanosecond resolution.
        created_at: seal::truncate_to_stored_precision(row.created_at),
        verdict,
        seal: row.seal,
    })
}

/// The verdict as stored (`JSONB`), parsed back into the type the digest covers.
///
/// `Value::Null` means there was no verdict; anything unparsable is an error
/// rather than a default, because a defaulted verdict would make a
/// high-risk decision recompute to a low-risk digest and verify clean.
fn verdict_from_cell(id: i64, cell: &Value) -> Result<Option<AuditVerdict>> {
    match cell {
        Value::Null => Ok(None),
        Value::Json(text) => {
            let value: serde_json::Value = serde_json::from_str(text)
                .with_context(|| format!("row {id} has an unparsable verdict column"))?;
            serde_json::from_value(value)
                .map(Some)
                .with_context(|| format!("row {id} has a verdict this version cannot read"))
        }
        other => Err(anyhow::anyhow!(
            "row {id} has a non-JSON verdict column: {other:?}"
        )),
    }
}

/// Appends `filter`'s run-preserving selection to `where_sql`, pushing bind
/// parameters onto `params` and numbering them from `params.len() + 1`.
///
/// Only the fields that select whole records: `subject_id`, `granted`, `since`,
/// `until`. `permission`, `min_risk` and `limit` are absent on purpose — see
/// [`DbAuditStore::verify_chain`].
fn push_run_filter(where_sql: &mut String, params: &mut Vec<Value>, filter: &AuditFilter) {
    if let Some(ref subject) = filter.subject_id {
        params.push(Value::Text(subject.clone()));
        where_sql.push_str(&format!(" AND subject_id = ${}", params.len()));
    }
    if let Some(granted) = filter.granted {
        params.push(Value::Bool(granted));
        where_sql.push_str(&format!(" AND granted = ${}", params.len()));
    }
    if let Some(since) = filter.since {
        params.push(stamp(since));
        where_sql.push_str(&format!(" AND created_at >= ${}", params.len()));
    }
    if let Some(until) = filter.until {
        params.push(stamp(until));
        where_sql.push_str(&format!(" AND created_at <= ${}", params.len()));
    }
}

/// One stored row as [`AuditRow`], reading the columns of [`AUDIT_COLUMNS`].
fn row_from_cells(columns: &[String], cells: &[Value]) -> Result<AuditRow> {
    let id = raw::as_i64(raw::cell(columns, cells, "id")?)?;
    let subject_id = raw::as_text(raw::cell(columns, cells, "subject_id")?)?;
    let subject_type = raw::as_text(raw::cell(columns, cells, "subject_type")?)?;
    let permission = raw::as_text(raw::cell(columns, cells, "permission")?)?;
    let endpoint = raw::as_text(raw::cell(columns, cells, "endpoint")?)?;
    let granted = match raw::cell(columns, cells, "granted")? {
        Value::Bool(flag) => *flag,
        other => return Err(anyhow::anyhow!("expected a boolean granted, got {other:?}")),
    };
    let created_at = as_stamp(raw::cell(columns, cells, "created_at")?)?;
    let verdict = verdict_from_cell(id, raw::cell(columns, cells, "verdict")?)?;
    let prev_hash = as_bytes(raw::cell(columns, cells, "prev_hash")?)?;
    let entry_hash = as_bytes(raw::cell(columns, cells, "entry_hash")?)?;
    let seal = seal::seal_from_bytes(&prev_hash, &entry_hash)?;

    Ok(AuditRow {
        id: Some(id),
        subject_id,
        subject_type,
        permission,
        endpoint,
        granted,
        created_at,
        verdict: verdict.map(|v| serde_json::to_value(v).unwrap_or(serde_json::Value::Null)),
        seal: Some(seal),
    })
}

fn read_rows(reply: &lacrymira::Reply) -> Result<Vec<AuditRow>> {
    match reply {
        lacrymira::Reply::Rows { columns, rows } => rows
            .iter()
            .map(|cells| row_from_cells(columns, cells))
            .collect(),
        // A zero-row SELECT comes back as `Affected(0)`, which is an empty
        // result and not an error.
        lacrymira::Reply::Affected(0) => Ok(Vec::new()),
        other => Err(anyhow::anyhow!(
            "expected rows from the audit query, got {other:?}"
        )),
    }
}

/// One stored row as the [`AuditEntry`] the verifier recomputes digests over.
fn entry_from_cells(columns: &[String], cells: &[Value]) -> Result<AuditEntry> {
    let id = raw::as_i64(raw::cell(columns, cells, "id")?)?;
    let verdict = verdict_from_cell(id, raw::cell(columns, cells, "verdict")?)?;
    let prev_hash = as_bytes(raw::cell(columns, cells, "prev_hash")?)?;
    let entry_hash = as_bytes(raw::cell(columns, cells, "entry_hash")?)?;
    let seal = seal::seal_from_bytes(&prev_hash, &entry_hash)?;
    Ok(AuditEntry {
        id: u64::try_from(id).context("a negative audit id came back")?,
        subject_id: raw::as_text(raw::cell(columns, cells, "subject_id")?)?,
        subject_type: raw::as_text(raw::cell(columns, cells, "subject_type")?)?,
        permission: raw::as_text(raw::cell(columns, cells, "permission")?)?,
        endpoint: raw::as_text(raw::cell(columns, cells, "endpoint")?)?,
        granted: match raw::cell(columns, cells, "granted")? {
            Value::Bool(flag) => *flag,
            other => return Err(anyhow::anyhow!("expected a boolean granted, got {other:?}")),
        },
        created_at: as_stamp(raw::cell(columns, cells, "created_at")?)?,
        verdict,
        seal: Some(seal),
    })
}

fn read_entries(reply: &lacrymira::Reply) -> Result<Vec<AuditEntry>> {
    match reply {
        lacrymira::Reply::Rows { columns, rows } => rows
            .iter()
            .map(|cells| entry_from_cells(columns, cells))
            .collect(),
        lacrymira::Reply::Affected(0) => Ok(Vec::new()),
        other => Err(anyhow::anyhow!(
            "expected rows from the audit verification query, got {other:?}"
        )),
    }
}

/// A retention policy: how long audit records are kept.
///
/// # What a policy does and does not do
///
/// It is a *value*, not a task: constructing one schedules nothing. Applying it
/// is an explicit [`DbAuditStore::prune_with`] call, and the export-before-prune
/// discipline on [`DbAuditStore::prune_before`] still applies.
///
/// # Why no `Default`, and where the number comes from
///
/// 《中华人民共和国网络安全法》第二十一条 requires network operators to keep network
/// logs for **at least six months**, and the 等保 (MLPS / GB/T 22239-2019)
/// audit control for level 3 adds that audit records must be protected, backed
/// up periodically, and not deleted or modified unexpectedly. Six months is a
/// floor written in law, not a tuning knob, so this type has no `Default`: the
/// deployment states its window, and one that intends to satisfy 等保三级 states
/// [`RetentionPolicy::MLPS_LEVEL3_FLOOR_DAYS`] or more. A hard-coded 180 inside
/// the library would be right for that regulation and wrong for every other
/// jurisdiction, and invisible at the call site.
///
/// The policy is a *target*, not a guarantee: "at least 180 days" also requires
/// that the prune job not run when the export failed, and that the archive has
/// its own retention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Days to keep. `0` is valid but means "prune everything older than
    /// today" — pass a real window.
    pub keep_days: u64,
}

impl RetentionPolicy {
    /// The 等保三级 / 网络安全法 floor, as this crate states it: 180 days.
    ///
    /// A named constant so a deployment that intends to meet the regulation says
    /// so at the call site instead of typing a number.
    pub const MLPS_LEVEL3_FLOOR_DAYS: u64 = 180;

    /// A policy keeping records for `keep_days` days.
    #[must_use]
    pub fn keep_days(keep_days: u64) -> Self {
        Self { keep_days }
    }

    /// A policy at the 等保三级 floor ([`Self::MLPS_LEVEL3_FLOOR_DAYS`]).
    ///
    /// Not a default, and applied nowhere: the host still decides when to prune.
    #[must_use]
    pub fn mlps_level3() -> Self {
        Self::keep_days(Self::MLPS_LEVEL3_FLOOR_DAYS)
    }

    /// The cutoff this policy implies at `now`: records created strictly before
    /// it are prunable.
    ///
    /// A `keep_days` too large for `chrono`'s range saturates at
    /// `DateTime::<Utc>::MIN_UTC` rather than panicking — the effect is "prune
    /// nothing", which is the safe direction for a retention window.
    #[must_use]
    pub fn cutoff(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        let days = i64::try_from(self.keep_days).unwrap_or(i64::MAX);
        Duration::try_days(days)
            .and_then(|window| now.checked_sub_signed(window))
            .unwrap_or(DateTime::<Utc>::MIN_UTC)
    }
}

/// [`AuditSink`] adapter over a [`PersistentAuditStore`].
///
/// This is the piece that lets a durable store be used anywhere an `AuditSink`
/// is expected — including
/// [`AuthorizationArbiter::with_audit`](crate::rbac::dynamic::arbiter::AuthorizationArbiter::with_audit)
/// — without teaching the arbiter about databases.
///
/// # `append` is best-effort, and says so
///
/// [`AuditSink::append`] returns `()` by contract: the audit write must never
/// fail, block or panic the decision it records. So a store error is **not**
/// propagated from here. It is:
///
/// - logged at `error` level under the `kirino::audit` target, with the subject
///   and the running failure count;
/// - counted in [`PersistentAuditSink::failures`], which is the value to export
///   as a metric and alert on.
///
/// That is a deliberate trade. **A deployment that needs a hard guarantee — "the
/// decision is not taken unless it is recorded" — must not rely on this
/// adapter.** It has two honest options: call
/// [`PersistentAuditStore::append_entry_with_id`] directly from the enforcement
/// point and act on the error, or use a synchronous sink of its own.
///
/// # `id`
///
/// `AuditEntry::id` is the store's id (`BIGSERIAL`), obtained from the insert —
/// not a counter in this object. A process-local counter here would drift from
/// the table on the first restart and disagree with every other replica. Because
/// `AuditSink::append` takes the entry by value and returns nothing, the assigned
/// id is not handed back to the caller: callers that need it call the store.
///
/// # `query` and `count`
///
/// [`AuditFilter`] carries filters the SPI does not (`permission`, `min_risk`),
/// so `query` asks the store for the subset it *can* express and then narrows in
/// memory. The cost: a query with `permission` or `min_risk` set reads at most
/// [`DEFAULT_QUERY_LIMIT`] (or `filter.limit`) rows and filters them, so it is
/// exact only while that window is at least as large as the caller's `limit`. A
/// caller paging a large history should filter on `subject_id` / `since` /
/// `until`, which are pushed down.
///
/// `count` pushes down `subject_id` and `granted` and **ignores** `permission`,
/// `min_risk`, `since` and `until`: the SPI has no equivalent, and counting in
/// memory would mean materialising the table. A host that needs an exact count
/// over the full filter must page through `query` and count.
pub struct PersistentAuditSink {
    store: std::sync::Arc<dyn PersistentAuditStore>,
    failures: std::sync::atomic::AtomicU64,
    succeeded: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for PersistentAuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistentAuditSink")
            .field("failures", &self.failures())
            .field("succeeded", &self.succeeded())
            .finish_non_exhaustive()
    }
}

impl PersistentAuditSink {
    /// A sink writing through `store`.
    #[must_use]
    pub fn new(store: std::sync::Arc<dyn PersistentAuditStore>) -> Self {
        Self {
            store,
            failures: std::sync::atomic::AtomicU64::new(0),
            succeeded: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The store behind this sink, for the operator paths a sink does not expose
    /// (`prune_before`, a verification with a custom filter).
    #[must_use]
    pub fn store(&self) -> &std::sync::Arc<dyn PersistentAuditStore> {
        &self.store
    }

    /// How many appends have failed since this sink was created.
    ///
    /// The one number to alert on: it stays at zero only while every decision
    /// this process recorded actually reached the store. It is per sink
    /// instance, so keep one sink per process and export the value periodically.
    #[must_use]
    pub fn failures(&self) -> u64 {
        self.failures.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many appends have succeeded since this sink was created.
    #[must_use]
    pub fn succeeded(&self) -> u64 {
        self.succeeded.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Maps an [`AuditEntry`] onto the store's [`AuditRow`].
fn row_from_entry(entry: &AuditEntry) -> AuditRow {
    AuditRow {
        id: None,
        subject_id: entry.subject_id.clone(),
        subject_type: entry.subject_type.clone(),
        permission: entry.permission.clone(),
        endpoint: entry.endpoint.clone(),
        granted: entry.granted,
        created_at: entry.created_at,
        verdict: entry
            .verdict
            .as_ref()
            .and_then(|verdict| serde_json::to_value(verdict).ok()),
        seal: None,
    }
}

/// Whether `entry` satisfies the parts of `filter` the store could not express.
fn matches_residual_filter(entry: &AuditEntry, filter: &AuditFilter) -> bool {
    if let Some(ref permission) = filter.permission {
        if entry.permission != *permission {
            return false;
        }
    }
    if let Some(min_risk) = filter.min_risk {
        let risk = entry.verdict.as_ref().map_or(0.0, |v| v.risk_score);
        if risk < min_risk {
            return false;
        }
    }
    true
}

/// A stored row as an [`AuditEntry`] for a sink query, carrying its seal.
fn entry_from_audit_row(row: AuditRow) -> AuditEntry {
    let verdict = row
        .verdict
        .as_ref()
        .and_then(|value| serde_json::from_value::<AuditVerdict>(value.clone()).ok());
    AuditEntry {
        id: row.id.and_then(|id| u64::try_from(id).ok()).unwrap_or(0),
        subject_id: row.subject_id,
        subject_type: row.subject_type,
        permission: row.permission,
        endpoint: row.endpoint,
        granted: row.granted,
        created_at: row.created_at,
        verdict,
        seal: row.seal,
    }
}

#[async_trait::async_trait]
impl AuditSink for PersistentAuditSink {
    /// Writes `entry` through the store. Never panics and never returns an error
    /// — [`AuditSink::append`] cannot — but a failure is counted
    /// ([`PersistentAuditSink::failures`]) and logged.
    async fn append(&self, entry: AuditEntry) {
        let subject = entry.subject_id.clone();
        match self
            .store
            .append_entry_with_id(&row_from_entry(&entry))
            .await
        {
            Ok(_id) => {
                self.succeeded
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Err(error) => {
                let failures = self
                    .failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1;
                tracing::error!(
                    target: "kirino::audit",
                    subject = %subject,
                    failures,
                    error = %error,
                    "the audit entry could not be persisted: this decision is not on record"
                );
            }
        }
    }

    /// Newest first; see the type's docs for which filters are pushed down.
    async fn query(&self, filter: &AuditFilter) -> Vec<AuditEntry> {
        let limit = filter.limit.unwrap_or(DEFAULT_QUERY_LIMIT);
        // One extra row so a residual filter cannot silently lose the last
        // match it needed.
        let rows = self
            .store
            .query_entries(
                filter.subject_id.as_deref(),
                filter.granted,
                Some(limit.saturating_add(1)),
                None,
            )
            .await;
        match rows {
            Ok(rows) => {
                let mut entries: Vec<AuditEntry> = rows
                    .into_iter()
                    .map(entry_from_audit_row)
                    .filter(|entry| matches_residual_filter(entry, filter))
                    .collect();
                entries.sort_by_key(|e| (std::cmp::Reverse(e.created_at), std::cmp::Reverse(e.id)));
                entries.truncate(limit);
                entries
            }
            Err(error) => {
                tracing::error!(
                    target: "kirino::audit",
                    error = %error,
                    "the audit query failed; returning no rows (a read failure, not an empty log)"
                );
                Vec::new()
            }
        }
    }

    /// The count of entries matching `subject_id` / `granted`; see the type's
    /// docs for the filters this does not apply.
    async fn count(&self, filter: &AuditFilter) -> u64 {
        match self
            .store
            .count_entries(filter.subject_id.as_deref(), filter.granted)
            .await
        {
            Ok(count) => count,
            Err(error) => {
                tracing::error!(
                    target: "kirino::audit",
                    error = %error,
                    "the audit count failed; reporting zero (a read failure, not an empty log)"
                );
                0
            }
        }
    }

    /// Verification is the store's, exposed through the capability method so
    /// `AuditLogger::verify_chain` works with this sink and answers honestly for
    /// one that does not chain.
    fn audit_chain_sink(&self) -> Option<std::sync::Arc<dyn AuditChainSink>> {
        Some(std::sync::Arc::new(StoreChainVerifier {
            store: self.store.clone(),
        }))
    }
}

/// The [`AuditChainSink`] view of a [`PersistentAuditStore`]: verification, which
/// a store may not support (its default `verify_chain` errors rather than
/// reporting an intact chain).
struct StoreChainVerifier {
    store: std::sync::Arc<dyn PersistentAuditStore>,
}

#[async_trait::async_trait]
impl AuditSink for StoreChainVerifier {
    /// Verification never writes: the sink's own `append` is the write path, and
    /// this handle exists so `AuditChainSink` (which requires `AuditSink`) can be
    /// offered as a capability.
    async fn append(&self, _entry: AuditEntry) {}

    async fn query(&self, filter: &AuditFilter) -> Vec<AuditEntry> {
        self.store
            .query_entries(
                filter.subject_id.as_deref(),
                filter.granted,
                filter.limit,
                None,
            )
            .await
            .map(|rows| rows.into_iter().map(entry_from_audit_row).collect())
            .unwrap_or_default()
    }

    async fn count(&self, filter: &AuditFilter) -> u64 {
        self.store
            .count_entries(filter.subject_id.as_deref(), filter.granted)
            .await
            .unwrap_or(0)
    }
}

#[async_trait::async_trait]
impl AuditChainSink for StoreChainVerifier {
    async fn verify_chain(&self, filter: &AuditFilter) -> Result<ChainStatus> {
        self.store.verify_chain(filter).await
    }
}

#[cfg(test)]
mod tests;
